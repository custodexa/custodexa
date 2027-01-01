package proxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/shareddrive"
	"github.com/custodexa/backend/pkg/guacamole"
)

// 圖形通道不帶檔案內容、上傳被擋時的原因、隧道開始的識別指令。
// 都經過真正的 Tunnel：一端是假的圖形閘道，另一端扮演瀏覽器。

type channelRig struct {
	t      *testing.T
	guacd  interface{ Write([]byte) (int, error) }
	client *websocket.Conn

	mu         sync.Mutex
	fromClient []string // 圖形閘道收到的指令
	fromGuacd  []string // 客戶端收到的指令
}

func newChannelRig(t *testing.T, tap *FileTap, sessionID uint) *channelRig {
	t.Helper()
	return newChannelRigWith(t, tap, sessionID, func(*Tunnel) {})
}

// newChannelRigWith 另可在隧道開始之前設定隧道
func newChannelRigWith(t *testing.T, tap *FileTap, sessionID uint, configure func(*Tunnel)) *channelRig {
	t.Helper()
	g := newFakeGuacd(t)
	conn := g.dial(t)
	r := &channelRig{t: t}
	side := g.accepted(t)
	r.guacd = side
	go func() {
		br := bufio.NewReader(side)
		for {
			in, err := guacamole.ReadInstruction(br)
			if err != nil {
				return
			}
			r.mu.Lock()
			r.fromClient = append(r.fromClient, in.Encode())
			r.mu.Unlock()
		}
	}()
	srv, cli := wsPair(t)
	r.client = cli
	go func() {
		for {
			_, b, err := cli.ReadMessage()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.fromGuacd = append(r.fromGuacd, string(b))
			r.mu.Unlock()
		}
	}()
	tunnel := NewTunnel(srv, conn, nil, nil, tap)
	tunnel.SetSessionID(sessionID)
	configure(tunnel)
	startTunnel(t, tunnel)
	return r
}

func (r *channelRig) guacdSends(ins ...*guacamole.Instruction) {
	r.t.Helper()
	for _, in := range ins {
		_, err := r.guacd.Write([]byte(in.Encode()))
		require.NoError(r.t, err)
	}
}

func (r *channelRig) clientSends(ins ...*guacamole.Instruction) {
	r.t.Helper()
	for _, in := range ins {
		require.NoError(r.t, r.client.WriteMessage(websocket.TextMessage, []byte(in.Encode())))
	}
}

// received 等到兩端都處理完已送出的指令，回傳各自收到的全部指令（不含記號）。
//
// 一個方向的指令可能讓另一個方向多出回覆（例如錯誤的確認），所以記號依序送：
// 先確認閘道方向處理完，再確認客戶端方向，最後再確認一次閘道方向。
func (r *channelRig) received() (atClient, atGuacd []string) {
	r.t.Helper()
	const mark = "987654321"
	wait := func(list *[]string, id string) {
		require.Eventually(r.t, func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return slices.Contains(*list, gi("sync", id).Encode())
		}, 5*time.Second, 5*time.Millisecond, "應收到記號")
	}
	r.guacdSends(gi("sync", mark+"1"))
	wait(&r.fromGuacd, mark+"1")
	r.clientSends(gi("sync", mark+"2"))
	wait(&r.fromClient, mark+"2")
	r.guacdSends(gi("sync", mark+"3"))
	wait(&r.fromGuacd, mark+"3")
	r.mu.Lock()
	defer r.mu.Unlock()
	isMark := func(s string) bool { return strings.Contains(s, mark) }
	return slices.DeleteFunc(slices.Clone(r.fromGuacd), isMark), slices.DeleteFunc(slices.Clone(r.fromClient), isMark)
}

func encoded(ins ...*guacamole.Instruction) []string {
	out := []string{}
	for _, in := range ins {
		out = append(out, in.Encode())
	}
	return out
}

func newChannelTap(t *testing.T, allow bool) (*FileTap, func(want int) []model.AuditLog) {
	t.Helper()
	db := setupFileTapDB(t)
	aid := uint(7)
	tap := NewFileTap(db, audit.NewDirectSink(db), 400, 1, &aid, "rdp")
	tap.SetDecider(func(string) bool { return allow })
	return tap, func(want int) []model.AuditLog {
		var rows []model.AuditLog
		require.Eventually(t, func() bool {
			rows = nil
			db.Order("id").Find(&rows)
			return len(rows) >= want
		}, 3*time.Second, 10*time.Millisecond, "稽核列")
		time.Sleep(30 * time.Millisecond) // 多寫的列也要看得到
		rows = nil
		db.Order("id").Find(&rows)
		require.Len(t, rows, want)
		return rows
	}
}

// 圖形閘道開的檔案串流：開始、內容、結束都不到客戶端，閘道收到錯誤的確認；
// 不論政策允許、禁止或沒有掛稽核旁路
func TestFileContentNeverReachesClient(t *testing.T) {
	taps := map[string]func(t *testing.T) *FileTap{
		"政策允許": func(t *testing.T) *FileTap { tap, _ := newChannelTap(t, true); return tap },
		"政策禁止": func(t *testing.T) *FileTap { tap, _ := newChannelTap(t, false); return tap },
		"沒有旁路": func(*testing.T) *FileTap { return nil },
	}
	opens := map[string]*guacamole.Instruction{
		"body": gi("body", "0", "3", "application/octet-stream", "/報表.xlsx"),
		"file": gi("file", "3", "application/octet-stream", "報表.xlsx"),
	}
	for tapName, newTap := range taps {
		for op, open := range opens {
			t.Run(tapName+"/"+op, func(t *testing.T) {
				r := newChannelRig(t, newTap(t), 0)
				r.guacdSends(open, gi("blob", "3", b64("機密")), gi("blob", "3", b64("內容")), gi("end", "3"))
				atClient, atGuacd := r.received()
				require.Empty(t, atClient, "客戶端不該收到任何檔案指令")
				require.Len(t, atGuacd, 1)
				ack, err := guacamole.DecodeInstruction(atGuacd[0])
				require.NoError(t, err)
				require.Equal(t, "ack", ack.Opcode)
				require.Equal(t, "3", ack.Args[0])
				require.NotEqual(t, "0", ack.Args[2], "確認必須是錯誤，閘道才會結束串流")
			})
		}
	}
}

// 其他串流不受影響；同一個編號先後用於剪貼簿與檔案時互不影響，閘道沒有送結束也一樣
func TestOtherStreamsUnaffected(t *testing.T) {
	r := newChannelRig(t, nil, 0)
	keep := []*guacamole.Instruction{
		gi("clipboard", "5", "text/plain"), gi("blob", "5", b64("第一次")), gi("end", "5"),
	}
	var opens []*guacamole.Instruction
	for i, in := range []*guacamole.Instruction{
		gi("clipboard", "5", "text/plain"), gi("audio", "5", "audio/wav"),
		gi("video", "5", "0", "video/mp4"), gi("img", "5", "14", "0", "image/png", "0", "0"),
		gi("pipe", "5", "text/plain", "p"), gi("argv", "5", "text/plain", "a"),
	} {
		opens = append(opens, in, gi("blob", "5", b64(fmt.Sprint("內容", i))))
	}
	r.guacdSends(keep...)
	for i := 0; i < len(opens); i += 2 { // 每種之前都先被檔案佔用一次，而且沒有送結束
		r.guacdSends(gi("body", "0", "5", "x/y", "/f"), gi("blob", "5", b64("檔案")))
		r.guacdSends(opens[i], opens[i+1])
	}
	r.guacdSends( // 不同編號交錯
		gi("file", "6", "x/y", "f"), gi("audio", "7", "audio/wav"),
		gi("blob", "6", b64("檔案")), gi("blob", "7", b64("聲音")), gi("end", "6"), gi("end", "7"),
		gi("size", "0", "800", "600"),
	)
	atClient, _ := r.received()
	want := append(encoded(keep...), encoded(opens...)...)
	want = append(want, encoded(gi("audio", "7", "audio/wav"), gi("blob", "7", b64("聲音")), gi("end", "7"), gi("size", "0", "800", "600"))...)
	require.Equal(t, want, atClient)
}

// 參數不足的檔案指令同樣不轉送；開啟過多不結束的串流時中止連線，不無限記錄
func TestFileStreamFilterEdges(t *testing.T) {
	var f fileStreamFilter
	for _, in := range []*guacamole.Instruction{gi("file"), gi("body"), gi("body", "0")} {
		if ok, ack, err := f.check(in); ok || ack != nil || err != nil {
			t.Errorf("%v = %v, %v, %v", in, ok, ack, err)
		}
	}
	for i := range maxBlockedFileStreams {
		if _, _, err := f.check(gi("file", fmt.Sprint(i), "x/y", "f")); err != nil {
			t.Fatalf("第 %d 個：%v", i, err)
		}
	}
	if _, _, err := f.check(gi("file", "0", "x/y", "f")); err != nil {
		t.Errorf("重複使用的編號不該算新的：%v", err)
	}
	if ok, _, err := f.check(gi("file", "x", "x/y", "f")); err == nil || ok {
		t.Error("超過上限應該回錯")
	}
}

// 客戶端的 get 不論政策都不到圖形閘道，並留一筆被拒
func TestGetNeverReachesGateway(t *testing.T) {
	for _, tc := range []struct {
		allow  bool
		reason string
	}{{true, transferReasonChannel}, {false, transferReasonPolicy}} {
		tap, rows := newChannelTap(t, tc.allow)
		r := newChannelRig(t, tap, 0)
		r.clientSends(gi("get", "0", "/薪資.xlsx"), gi("get", "0"), gi("get"))
		_, atGuacd := r.received()
		require.Empty(t, atGuacd)
		got := rows(3)
		named := 0
		for _, row := range got {
			require.Equal(t, model.ActionFileDownload, row.Action)
			require.Equal(t, model.StatusDenied, row.Status)
			require.Equal(t, tc.reason, detailOf(t, row)["reason"])
			if row.Path == "/薪資.xlsx" {
				named++
			}
		}
		require.Equal(t, 1, named, "檔名要留在紀錄")
	}
	r := newChannelRig(t, nil, 0)
	r.clientSends(gi("get", "0", "/x"))
	_, atGuacd := r.received()
	require.Empty(t, atGuacd, "沒有旁路時也不轉送")
}

func detailOf(t *testing.T, row model.AuditLog) map[string]any {
	t.Helper()
	m := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(row.Details), &m), row.Details)
	return m
}

// 上傳被擋時訊息欄是固定的原因碼，稽核記同一個原因；政策與空間同時成立時記政策；
// 被擋的內容不轉送；圖形閘道自己回的 771 照原樣，不帶平台的原因碼
func TestUploadDenialReasons(t *testing.T) {
	for _, kind := range []string{"put", "file"} {
		for _, tc := range []struct {
			name, gate   string
			allow        bool
			reason, code string
		}{
			{"政策", "", false, "global_policy", "771"},
			{"空間不足", shareddrive.ReasonLowSpace, true, "shared_low_space", "513"},
			{"目錄不可用", shareddrive.ReasonUnavailable, true, "shared_unavailable", "513"},
			{"政策與空間", shareddrive.ReasonLowSpace, false, "global_policy", "771"},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				tap, rows := newChannelTap(t, tc.allow)
				tap.SetUploadGate(func() string { return tc.gate })
				r := newChannelRig(t, tap, 0)
				r.clientSends(openStream(kind, "4", "a.txt"), gi("blob", "4", b64("內容")), gi("end", "4"))
				atClient, atGuacd := r.received()
				require.Empty(t, atGuacd, "被擋的上傳不得有任何指令到圖形閘道")
				require.Equal(t, encoded(gi("ack", "4", tc.reason, tc.code)), atClient)
				row := rows(1)[0]
				require.Equal(t, model.StatusDenied, row.Status)
				require.Equal(t, openedPath(kind, "a.txt"), row.Path)
				require.Equal(t, tc.reason, detailOf(t, row)["reason"])
			})
		}
	}
	tap, rows := newChannelTap(t, true)
	tap.SetUploadGate(func() string { return "" })
	r := newChannelRig(t, tap, 0)
	up := encoded(gi("file", "4", "x/y", "a.txt"), gi("blob", "4", b64("內容")))
	r.clientSends(gi("file", "4", "x/y", "a.txt"), gi("blob", "4", b64("內容")))
	own := gi("ack", "4", "FAIL (CANNOT OPEN)", "771")
	r.guacdSends(own)
	atClient, atGuacd := r.received()
	require.Equal(t, up, atGuacd)
	require.Equal(t, encoded(own), atClient)
	require.Equal(t, "started", detailOf(t, rows(1)[0])["phase"])
}

// 上傳閘逐次判定：擋下只影響新的上傳，進行中的繼續；放開後新的上傳可以開始
func TestUploadGateAppliesToNewUploadsOnly(t *testing.T) {
	tap, _ := newChannelTap(t, true)
	reason := ""
	tap.SetUploadGate(func() string { return reason })
	require.True(t, tap.Observe(gi("file", "1", "x/y", "a")).Forward)
	reason = shareddrive.ReasonLowSpace
	require.False(t, tap.Observe(gi("file", "2", "x/y", "b")).Forward)
	for range 3 {
		require.True(t, tap.Observe(gi("blob", "1", b64("進行中"))).Forward)
	}
	require.True(t, tap.Observe(gi("end", "1")).Forward)
	require.False(t, tap.Observe(gi("blob", "2", b64("被擋"))).Forward)
	reason = ""
	require.True(t, tap.Observe(gi("file", "3", "x/y", "c")).Forward)
}

// RDP 的 file 記成實際落點，與 put 相同；VNC 的名稱維持原樣
func TestFileOpcodeAuditPath(t *testing.T) {
	for in, want := range map[string]string{
		"報表 一.xlsx": "/報表 一.xlsx", "a/b.txt": "/a_b.txt", "/abs.txt": "/_abs.txt",
		"../up.txt": "/.._up.txt", `x\..\y`: "/x_.._y",
	} {
		tap, rows := newChannelTap(t, true)
		tap.Observe(gi("file", "1", "x/y", in))
		require.Equal(t, want, rows(1)[0].Path)
	}
	tap, rows := newChannelTap(t, true)
	tap.protocol = "vnc"
	tap.Observe(gi("file", "1", "x/y", "a.txt"))
	require.Equal(t, "a.txt", rows(1)[0].Path)
}

// 隧道開始的第一則是識別指令，值為會話編號；圖形閘道收不到它。沒有會話編號時不送
func TestSessionIdentifierComesFirst(t *testing.T) {
	r := newChannelRig(t, nil, 4321)
	r.guacdSends(gi("size", "0", "800", "600"))
	atClient, atGuacd := r.received()
	require.Equal(t, []string{"0.,4.4321;", gi("size", "0", "800", "600").Encode()}, atClient)
	require.Empty(t, atGuacd)

	atClient, _ = newChannelRig(t, nil, 0).received()
	require.Empty(t, atClient)
}

// 共用磁碟的狀態決定連線參數、上傳閘與連線建立紀錄的欄位
func TestDriveStatusInConnection(t *testing.T) {
	if got := driveDetail(nil); got != "" {
		t.Errorf("不是 RDP 時不該有欄位：%q", got)
	}
	plain := &ConnectionHandler{}
	drive := plain.acquireDrive(t.Context(), "rdp-1")
	defer drive.End()
	params := map[string]string{}
	applyDriveParams(params, drive)
	want := map[string]string{"enable-drive": "true", "drive-name": "Shared",
		"drive-path": "/tmp/guacdrive-rdp-1", "create-drive-path": "true"}
	require.Equal(t, want, params)
	require.Empty(t, driveDetail(drive), "沒有設定共用目錄時不寫")

	h := &ConnectionHandler{}
	h.SetSharedDrive(shareddrive.NewManager(shareddrive.Config{Dir: "/nonexistent/rdp-shared"}))
	broken := h.acquireDrive(t.Context(), "rdp-2")
	defer broken.End()
	params = map[string]string{}
	applyDriveParams(params, broken)
	require.Empty(t, params, "目錄不能用時不啟用磁碟，連線照常")
	require.Equal(t, `,"shared_drive":"unavailable"`, driveDetail(broken))
	require.Equal(t, shareddrive.ReasonUnavailable, broken.UploadBlock())
}
