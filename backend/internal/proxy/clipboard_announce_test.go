package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/custodexa/backend/internal/modules/session"
	"github.com/custodexa/backend/pkg/crypto"
	"github.com/custodexa/backend/pkg/guacamole"
)

// 連線建立時告知客戶端的剪貼簿能力。從連線入口走完整路徑，
// 同時看圖形閘道收到的參數與客戶端收到的指令，兩邊必須是同一個判定。

// announceRun 一次連線的觀察結果
type announceRun struct {
	params   map[string]string // 圖形閘道在 connect 收到的參數
	atClient []string          // 客戶端依序收到的指令，到第一個圖形指令為止
	atGuacd  []string          // 握手之後圖形閘道收到的指令操作碼
}

func connectForAnnounce(t *testing.T, protocol string, configure func(h *ConnectionHandler, policies *policy.SecurityPolicyService)) announceRun {
	t.Helper()
	h, db := setupGraphicsRedeemTest(t)
	require.NoError(t, db.Model(&model.Asset{}).Where("id = ?", 1).Update("protocol", protocol).Error)
	enc, err := aesColumnCodec(t, make([]byte, 32)).EncryptFor(t.Context(), crypto.CipherRef{Table: "credential_secret_versions", Column: "password_enc"}, "test-only")
	require.NoError(t, err)
	cred := model.Credential{Scope: model.CredentialScopeDedicated, Username: "op", SecretType: model.ChangeSecretTypePassword}
	require.NoError(t, db.Create(&cred).Error)
	ver := model.CredentialSecretVersion{CredentialID: cred.ID, VersionNo: 1, SecretType: model.ChangeSecretTypePassword, PasswordEnc: enc, CreatedReason: model.CredentialVersionReasonManual}
	require.NoError(t, db.Create(&ver).Error)
	require.NoError(t, db.Create(&model.AssetAccount{AssetID: 1, Username: "op", IsDefault: true, CredentialID: cred.ID, EffectiveVersionID: &ver.ID}).Error)
	pool, err := database.DB.DB()
	require.NoError(t, err)
	pool.SetMaxOpenConns(1)
	h.SessionService = session.NewSessionService(h.Registry)
	configure(h, policy.NewSecurityPolicyService(db))

	gate := newFakeGuacd(t)
	addr := strings.Split(gate.ln.Addr().String(), ":")
	h.GuacdHost = addr[0]
	h.GuacdPort, _ = strconv.Atoi(addr[1])
	names := []string{"3.1.0", "disable-copy", "disable-paste"}
	params := make(chan map[string]string, 1)
	after := make(chan []string, 1)
	go func() {
		peer := <-gate.connCh
		defer peer.Close()
		r := bufio.NewReader(peer)
		_, _ = guacamole.ReadInstruction(r) // select
		_, _ = io.WriteString(peer, gi("args", names...).Encode())
		var in *guacamole.Instruction
		for range 5 { // size、audio、video、image、connect
			in, _ = guacamole.ReadInstruction(r)
		}
		got := map[string]string{}
		if in != nil && len(in.Args) == len(names) {
			for i, name := range names {
				got[name] = in.Args[i]
			}
		}
		params <- got
		// 握手一完成就送圖形指令，告知若排在轉送之後就會落後
		_, _ = io.WriteString(peer, gi("ready", "id").Encode()+gi("size", "0", "800", "600").Encode())
		var ops []string
		for {
			in, err := guacamole.ReadInstruction(r)
			if err != nil {
				after <- ops
				return
			}
			ops = append(ops, in.Opcode)
			if in.Opcode == "sync" {
				after <- ops
				return
			}
		}
	}()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	returned := make(chan struct{})
	router.GET("/connect", func(c *gin.Context) { defer close(returned); h.HandleConnect(c) })
	srv := httptest.NewServer(router)
	defer srv.Close()
	token, err := h.ConnectTokens.IssueConnectToken(t.Context(), ConnectGrant{UserID: 1, AssetID: 1})
	require.NoError(t, err)
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/connect?connect_token="+url.QueryEscape(token), nil)
	require.NoError(t, err)
	defer client.Close()

	run := announceRun{params: <-params}
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		_, msg, err := client.ReadMessage()
		require.NoError(t, err)
		run.atClient = append(run.atClient, string(msg))
		if strings.HasPrefix(string(msg), "4.size,") {
			break
		}
	}
	// 客戶端送一個記號，圖形閘道在它之前收到的就是平台自己送的
	require.NoError(t, client.WriteMessage(websocket.TextMessage, []byte(gi("sync", "1").Encode())))
	select {
	case run.atGuacd = <-after:
	case <-time.After(5 * time.Second):
		t.Fatal("圖形閘道沒有收到記號")
	}
	client.Close()
	<-returned
	return run
}

// withClipboardPolicy 掛上政策服務並設定剪貼簿兩鍵
func withClipboardPolicy(t *testing.T, send, recv bool) func(*ConnectionHandler, *policy.SecurityPolicyService) {
	return func(h *ConnectionHandler, policies *policy.SecurityPolicyService) {
		for key, v := range map[string]bool{policy.PolicyClipboardSendEnabled: send, policy.PolicyClipboardRecvEnabled: recv} {
			_, err := policies.Update(key, strconv.FormatBool(v), "fixture")
			require.NoError(t, err)
		}
		h.SetDataTransfer(policy.NewDataTransferService(policies))
	}
}

func bit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// 四種組合：告知的值與圖形閘道收到的參數一致，方向沒有對調
func TestClipboardAnnounceMatchesGateway(t *testing.T) {
	for _, protocol := range []string{"rdp", "vnc"} {
		for _, send := range []bool{true, false} {
			for _, recv := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/send=%t/recv=%t", protocol, send, recv), func(t *testing.T) {
					run := connectForAnnounce(t, protocol, withClipboardPolicy(t, send, recv))
					require.Contains(t, run.atClient, gi("custodexa-clipboard", bit(send), bit(recv)).Encode())
					require.Equal(t, strconv.FormatBool(!send), run.params["disable-paste"])
					require.Equal(t, strconv.FormatBool(!recv), run.params["disable-copy"])
				})
			}
		}
	}
}

// 順序固定：會話編號、剪貼簿能力、圖形指令；只送一次
func TestClipboardAnnounceOrder(t *testing.T) {
	run := connectForAnnounce(t, "rdp", withClipboardPolicy(t, true, false))
	require.Equal(t, encoded(gi("", "1"), gi("custodexa-clipboard", "1", "0"), gi("size", "0", "800", "600")), run.atClient)
}

// 不寫入圖形閘道，所以不會進入錄影
func TestClipboardAnnounceNotSentToGateway(t *testing.T) {
	run := connectForAnnounce(t, "vnc", withClipboardPolicy(t, true, true))
	require.Contains(t, run.atClient, gi("custodexa-clipboard", "1", "1").Encode(), "沒有告知時下一行的斷言沒有意義")
	require.Equal(t, []string{"sync"}, run.atGuacd)
}

// 沒有政策服務時圖形閘道採自身預設，平台不知道實際值，不告知
func TestClipboardAnnounceSkippedWithoutPolicy(t *testing.T) {
	run := connectForAnnounce(t, "rdp", func(*ConnectionHandler, *policy.SecurityPolicyService) {})
	require.Equal(t, map[string]string{"3.1.0": "3.1.0", "disable-copy": "", "disable-paste": ""}, run.params)
	require.Equal(t, encoded(gi("", "1"), gi("size", "0", "800", "600")), run.atClient)
}

// 判定失敗：不論解析回了什麼，圖形閘道的參數與告知的值都是全部不允許
func TestClipboardAnnounceResolveFailure(t *testing.T) {
	for _, protocol := range []string{"rdp", "vnc"} {
		params := map[string]string{}
		applied := applyResolvedTransfer(params, protocol, allAllowed(), errors.New("政策讀取失敗"))
		require.Equal(t, "true", params["disable-paste"])
		require.Equal(t, "true", params["disable-copy"])

		srv, cli := wsPair(t)
		tunnel := NewTunnel(srv, nil, nil, nil, nil)
		tunnel.SetClipboardCapabilities(applied)
		require.NoError(t, tunnel.announceClipboard())
		require.NoError(t, cli.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, msg, err := cli.ReadMessage()
		require.NoError(t, err)
		require.Equal(t, gi("custodexa-clipboard", "0", "0").Encode(), string(msg))
	}
}

// 建線之後政策改變，不影響已經套用的那一份，也不再告知
func TestClipboardAnnounceOncePerConnection(t *testing.T) {
	r := newChannelRigWith(t, nil, 9, func(tn *Tunnel) {
		tn.SetClipboardCapabilities(policy.TransferCapabilities{ClipboardRecv: true})
	})
	r.guacdSends(gi("size", "0", "800", "600"), gi("clipboard", "1", "text/plain"), gi("end", "1"))
	r.clientSends(gi("clipboard", "1", "text/plain"), gi("end", "1"))
	atClient, atGuacd := r.received()
	announce := gi("custodexa-clipboard", "0", "1").Encode()
	require.Equal(t, 1, slices.Index(atClient, announce))
	require.Equal(t, 1, len(slices.DeleteFunc(slices.Clone(atClient), func(s string) bool { return s != announce })))
	require.NotContains(t, atGuacd, announce)
}
