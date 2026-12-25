package sessionfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/custodexa/backend/internal/model"
)

// chunkSize 一次讀進記憶體的量，也是最後一塊之前留住不送的上限。
const chunkSize = 256 << 10

// pieceSize 一次寫進回應的量；每寫完一段就重新計算寫出的時限，並記為收下內容。
const pieceSize = 32 << 10

// Denial 政策、帳號或來源網段沒有通過。
type Denial struct {
	Reason Reason
	// Cause 只補充稽核需要的成因，不回給客戶端
	Cause string
}

// recorded 這種拒絕要不要留「被拒」的紀錄；平台自己判斷不出來的不算被拒。
func (d *Denial) recorded() bool { return d.Reason != ReasonServerError }

// Gate 判定現在能不能下載：帳號現況、來源網段與傳輸政策。nil 代表通過。
type Gate func(ctx context.Context, l *Live) *Denial

// Redemption 一次兌換帶來的資料。
type Redemption struct {
	SessionID uint
	Transfer  int
	Ticket    string
	Browser   string
	ClientIP  string
}

// Refusal 沒有送出任何標頭與內容、要由呼叫端回應的結果。Ended、Ticket、Denial、Err 恰有一個有值。
type Refusal struct {
	// Ended 兌換成功之後才被取消、切斷或隨連線結束：不是被拒，沒有開始紀錄的不留紀錄。對外與票證無效相同
	Ended bool
	// Ticket 票證無效的原因，已寫進操作日誌。對外的回應 SHALL 完全相同
	Ticket TicketDenial
	Denial *Denial
	Err    error
	// Live 票證所屬的連線；票證不存在時為 nil
	Live *Live
}

// delivery 一次兌換之後的送出過程。
type delivery struct {
	h      *Hub
	l      *Live
	d      *Download
	r      *http.Request
	w      http.ResponseWriter
	rc     *http.ResponseController
	gate   Gate
	base   Stamp
	who    subject
	ctx    context.Context
	file   File
	digest hash.Hash
	// headed 標頭已經送出；之後的失敗只能中止連線，不能再回應錯誤
	headed bool
}

// Deliver 以票證換內容。回傳非 nil 時沒有送出任何標頭與內容，由呼叫端回應錯誤；
// 回 nil 時回應已經處理完：送完、或已送出標頭後中止。中止時直接返回，
// 送出的量少於宣告的大小，連線會由 HTTP 伺服器關閉，客戶端得到的是讀取錯誤而不是完整的檔案。
func (h *Hub) Deliver(w http.ResponseWriter, r *http.Request, in Redemption, gate Gate) *Refusal {
	g, denied := h.tickets.redeem(in.Ticket, in.Browser, in.SessionID, in.Transfer)
	if denied != TicketOK {
		if g != nil {
			// 票證是真的而這次不能用：已經失效，等下去也不會有人來兌換
			g.download.expire()
		}
		return h.refuseTicket(g, in, denied)
	}
	l, d := g.live, g.download
	if !h.beginServe() { // 停止服務中，票證隨連線失效
		d.end(ReasonConnectionClosed)
		return h.refuseTicket(g, in, TicketInvalid)
	}
	defer h.serving.Done()
	if !d.redeem() { // 下載已先被取消、到期或隨連線結束，票證只是還沒移除
		why := TicketInvalid
		if d.Snapshot().Reason == ReasonTicketExpired {
			why = TicketExpired
		}
		return h.refuseTicket(g, in, why)
	}
	defer d.settle()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(d.ctx, cancel)()
	x := &delivery{h: h, l: l, d: d, r: r, w: w, rc: http.NewResponseController(innermost(w)), gate: gate,
		base: g.base, who: subject{live: l, clientIP: in.ClientIP, path: d.Snapshot().Path}, ctx: ctx, digest: sha256.New()}
	l.cfg.Touch()
	return x.run()
}

// refuseTicket 票證不能用：每一次都留一筆被拒的紀錄。
func (h *Hub) refuseTicket(g *grant, in Redemption, why TicketDenial) *Refusal {
	h.noteTicketDenied(g, in, why)
	ref := &Refusal{Ticket: why}
	if g != nil {
		ref.Live = g.live
	}
	return ref
}

// innermost 取出最內層的寫入面：外層包裝的 Flush 不回報錯誤，而切斷要靠錯誤得知。
func innermost(w http.ResponseWriter) http.ResponseWriter {
	for {
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return w
		}
		w = u.Unwrap()
	}
}

func (x *delivery) run() *Refusal {
	if ref := x.admit(); ref != nil {
		return ref
	}
	defer x.file.Close()
	// 取消與連線結束時，讓卡在寫出的呼叫立即返回
	x.d.setAbort(func() { _ = x.rc.SetWriteDeadline(time.Unix(1, 0)) })
	defer x.restoreWrites()

	// 空檔沒有內容可以保留，送出標頭就等於送完，所以先寫紀錄與核對，最後才送標頭
	empty := x.base.Size == 0
	if !empty && !x.observe() || !x.register() {
		return x.unanswered(nil)
	}
	if den := x.finalCheck(); den != nil {
		return x.unanswered(den)
	}
	if x.d.release() {
		// 已被取消或中止時 end 與 complete 都不改變結果，由先成立的原因決定
		if reason := x.transmit(empty); reason != "" {
			x.d.end(reason)
		} else {
			x.d.complete()
		}
	}
	x.d.settle()
	x.finish()
	return x.unanswered(nil)
}

// restoreWrites 回應還能繼續使用時收回寫出的時限：標頭還沒送出，要由呼叫端回應錯誤；
// 或內容已全部寫出，同一條連線可能接著處理下一個請求。其餘的留著時限，讓伺服器立即關閉連線。
func (x *delivery) restoreWrites() {
	x.d.setAbort(nil)
	if s := x.d.Snapshot(); !x.headed || s.Sent == s.Size {
		_ = x.rc.SetWriteDeadline(time.Time{})
	}
}

// unanswered 標頭還沒送出時，把結束的原因交給呼叫端回應；已送出則回 nil。
func (x *delivery) unanswered(den *Denial) *Refusal {
	if x.headed {
		return nil
	}
	if den != nil {
		return &Refusal{Denial: den, Live: x.l}
	}
	switch x.d.Snapshot().Reason {
	case ReasonSourceChanged:
		return &Refusal{Err: fail(KindChanged, "changed"), Live: x.l}
	case ReasonServerError, ReasonReadError:
		return &Refusal{Err: fail(KindRead, "not started"), Live: x.l}
	case ReasonStalled:
		return &Refusal{Err: fail(KindTimeout, "not started"), Live: x.l}
	}
	return &Refusal{Ended: true, Live: x.l}
}

// admit 再判定一次政策、帳號與來源，並核對檔案與簽票時相同。
func (x *delivery) admit() *Refusal {
	if den := x.gate(x.ctx, x.l); den != nil {
		if !x.d.end(x.reasonOr(den.Reason)) || x.r.Context().Err() != nil {
			return &Refusal{Ended: true, Live: x.l}
		}
		x.l.NoteDenied(x.who.clientIP, x.who.path, false, den)
		return &Refusal{Denial: den, Live: x.l}
	}
	ctx, cancel := context.WithTimeout(x.ctx, x.h.timing.ReadLimit)
	defer cancel()
	f, err := x.l.cfg.Source.Open(ctx, x.who.path)
	if err == nil {
		switch x.l.cfg.Source.Compare(x.base, f.Stamp()) {
		case Busy:
			err = fail(KindBusy, "open for writing")
		case Changed:
			err = fail(KindChanged, "changed since the ticket was issued")
		}
		if err != nil {
			_ = f.Close()
		}
	}
	if err != nil {
		if !x.d.end(x.reasonOr(reasonOfKind(KindOf(err)))) {
			return &Refusal{Ended: true, Live: x.l}
		}
		return &Refusal{Err: err, Live: x.l}
	}
	x.file = f
	x.who.realPath = f.RealPath()
	return nil
}

// reasonOr 瀏覽器已經切斷時以它為準，否則用 reason。
func (x *delivery) reasonOr(reason Reason) Reason {
	if x.r.Context().Err() != nil {
		return ReasonClientAborted
	}
	return reason
}

// observe 送出標頭而不送內容，等一小段時間，看瀏覽器有沒有切斷。
// 沒有通過的直接結束，不留紀錄：沒有內容離開。
func (x *delivery) observe() bool {
	if err := x.sendHeader(); err != nil {
		x.d.end(ReasonClientAborted)
		return false
	}
	select {
	case <-time.After(x.h.timing.Observe):
	case <-x.ctx.Done():
	}
	if x.ctx.Err() != nil {
		x.d.end(ReasonClientAborted)
		return false
	}
	return true
}

func (x *delivery) sendHeader() error {
	_ = x.rc.SetWriteDeadline(time.Now().Add(x.h.timing.WriteStall))
	// 先確認再設標頭：已結束的由呼叫端回應錯誤，不能帶著檔案的長度與附件標頭
	if x.d.ctx.Err() != nil {
		return x.d.ctx.Err()
	}
	h := x.w.Header()
	h.Set("Content-Length", strconv.FormatInt(x.base.Size, 10))
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", contentDisposition(baseName(x.who.path)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Accel-Buffering", "no")
	x.headed = true
	x.w.WriteHeader(http.StatusOK)
	if f, ok := x.w.(http.Flusher); ok {
		f.Flush()
	}
	return x.rc.Flush()
}

// register 寫入開始紀錄。沒有確認寫成就結束這一次，並交代事後確認：
// 其實寫進去了就補一筆未完成，沒有就不留紀錄。
func (x *delivery) register() bool {
	s := x.d.Snapshot()
	size := s.Size
	ev := x.who.event(model.ActionFileDownload, model.StatusSuccess,
		Details{Phase: PhaseStarted, Stream: streamID(s.Transfer), Size: &size})
	ctx, cancel := context.WithTimeout(x.ctx, x.h.timing.StartLimit)
	defer cancel()
	if err := x.h.recorder.start(ctx, startKey(x.l.cfg.SessionID, s.Transfer), ev); err != nil {
		if x.d.end(x.reasonOr(ReasonServerError)) && x.d.Snapshot().Reason == ReasonServerError {
			x.h.recorder.report(err)
		}
		x.d.settle()
		x.record(true)
		return false
	}
	return true
}

// finalCheck 放行前最後一次核對。被拒時結果記為拒絕；瀏覽器已切斷或下載已結束的記為未完成。
// 回傳非 nil 只代表被拒；下載已結束的由 release 擋下。
func (x *delivery) finalCheck() *Denial {
	den := x.gate(x.ctx, x.l)
	if x.r.Context().Err() != nil {
		x.d.end(ReasonClientAborted)
		return nil
	}
	if den == nil || !x.d.end(den.Reason) {
		return nil
	}
	x.d.settle()
	if !den.recorded() {
		x.finish()
		return den
	}
	s, zero := x.d.Snapshot(), int64(0)
	x.write(x.who.event(model.ActionFileDownload, model.StatusDenied, Details{Phase: PhaseDenied,
		Stream: streamID(s.Transfer), Size: &zero, Reason: string(den.Reason), Cause: den.Cause}), false)
	return den
}

// transmit 送出內容，回傳沒有做完的原因；空字串代表全部寫出，而且檔案沒有變動。
func (x *delivery) transmit(empty bool) Reason {
	if empty {
		if reason := x.verifyUnchanged(); reason != "" {
			return reason
		}
		if x.sendHeader() != nil {
			return ReasonClientAborted
		}
		return ""
	}
	buf := make([]byte, min(chunkSize, x.base.Size))
	for left := x.base.Size; left > 0; {
		p := buf[:min(left, chunkSize)]
		if reason := x.fill(p); reason != "" {
			return reason
		}
		left -= int64(len(p))
		// 最後一塊先不送，確認檔案沒有變動才送
		if left == 0 {
			if reason := x.verifyUnchanged(); reason != "" {
				return reason
			}
		}
		if reason := x.push(p); reason != "" {
			return reason
		}
	}
	return ""
}

// fill 讀滿 p；每次讀取各有時限。
func (x *delivery) fill(p []byte) Reason {
	for len(p) > 0 {
		ctx, cancel := context.WithTimeout(x.ctx, x.h.timing.ReadStall)
		n, err := x.file.Read(ctx, p)
		cancel()
		p = p[n:]
		if err != nil && len(p) > 0 {
			return x.readFailure(err)
		}
	}
	return ""
}

func (x *delivery) readFailure(err error) Reason {
	switch {
	case x.r.Context().Err() != nil:
		return ReasonClientAborted
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ReasonSourceChanged // 讀到結尾而量不夠：檔案變短了
	case KindOf(err) == KindTimeout:
		return ReasonStalled
	case KindOf(err) == KindClosed && x.l.ctx.Err() != nil:
		return ReasonConnectionClosed
	}
	return ReasonReadError
}

func (x *delivery) verifyUnchanged() Reason {
	ctx, cancel := context.WithTimeout(x.ctx, x.h.timing.ReadStall)
	defer cancel()
	now, err := x.file.Inspect(ctx)
	if err != nil {
		return x.readFailure(err)
	}
	switch x.l.cfg.Source.Compare(x.base, now) {
	case Unchanged:
	case Grown:
		x.d.markGrew()
	default:
		return ReasonSourceChanged
	}
	return ""
}

// push 把一塊寫進回應。先設定時限再確認沒有被中止：中止的一方是先改狀態再收回時限，
// 兩者的次序保證不會有一段在中止之後仍卡在寫出。
func (x *delivery) push(p []byte) Reason {
	for len(p) > 0 {
		piece := p[:min(len(p), pieceSize)]
		_ = x.rc.SetWriteDeadline(time.Now().Add(x.h.timing.WriteStall))
		if !x.d.sending() {
			return ReasonConnectionClosed // 結束的原因已由中止的一方寫入
		}
		n, err := x.w.Write(piece)
		if err == nil {
			err = x.rc.Flush()
		}
		x.d.addSent(int64(n))
		if err != nil {
			return ReasonClientAborted
		}
		x.digest.Write(piece)
		x.l.cfg.Touch()
		p = p[len(piece):]
	}
	return ""
}

// finish 依最後的狀態寫入結果。
func (x *delivery) finish() { x.record(false) }

func (x *delivery) record(startUnknown bool) {
	s := x.d.Snapshot()
	sent, size := s.Sent, s.Size
	det := Details{Phase: PhaseIncomplete, Stream: streamID(s.Transfer), Size: &sent, FileSize: &size, Reason: string(s.Reason)}
	status := model.StatusFailure
	if s.Completed {
		status = model.StatusSuccess
		det = Details{Phase: PhaseCompleted, Stream: det.Stream, Size: &size, Grew: s.Grew,
			SHA256: hex.EncodeToString(x.digest.Sum(nil))}
	}
	x.write(x.who.event(model.ActionFileDownload, status, det), startUnknown)
}

// write 寫入結果。不跟著請求取消：瀏覽器已經離開時，結果仍要寫。
func (x *delivery) write(ev Event, startUnknown bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(x.ctx), x.h.timing.StartLimit)
	defer cancel()
	x.h.recorder.result(ctx, x.l.cfg.SessionID, x.d.Snapshot().Transfer, ev, startUnknown)
}

func streamID(transfer int) string { return "download:" + strconv.Itoa(transfer) }

// reasonOfKind 放行之前的檔案錯誤對應的結束原因。
func reasonOfKind(k Kind) Reason {
	switch k {
	case KindBusy:
		return ReasonFileBusy
	case KindChanged, KindNotFound, KindInvalidPath:
		return ReasonFileChanged
	case KindTargetUnreachable:
		return ReasonTargetUnreachable
	case KindHostKeyMismatch:
		return ReasonHostKeyMismatch
	case KindAssetChanged:
		return ReasonAssetChanged
	case KindClosed:
		return ReasonConnectionClosed
	}
	return ReasonServerError
}
