package identity

import (
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/custodexa/backend/internal/model"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// passkey 的網域（RP ID）與可用條件。
//
// 網域取自對外位址設定（PUBLIC_BASE_URL）的主機名，允許的來源取它的 scheme、主機名與埠；
// 不新增設定欄位，也不由請求標頭推導（反向代理多層轉發下推導必然出錯）。
//
// 可用條件：對外位址是 https 且主機名是網域名稱（不是 IP 位址），或主機名是 localhost。
// 未設定、不是 https、主機名為 IP 位址、或無法解析時一律不可用。不可用時不提供登錄與驗證，
// 但「帳號有第二因子」的判定不受影響（見 second_factor.go）。

// PasskeyUnavailableReason 不可用的原因（機器碼，前端據此顯示說明）。
type PasskeyUnavailableReason string

const (
	// PasskeyReasonNone 可用
	PasskeyReasonNone PasskeyUnavailableReason = ""
	// PasskeyReasonNotConfigured 對外位址未設定
	PasskeyReasonNotConfigured PasskeyUnavailableReason = "base_url_not_configured"
	// PasskeyReasonInvalid 對外位址無法解析或缺主機名
	PasskeyReasonInvalid PasskeyUnavailableReason = "base_url_invalid"
	// PasskeyReasonNotHTTPS 對外位址不是 https（localhost 除外）
	PasskeyReasonNotHTTPS PasskeyUnavailableReason = "base_url_not_https"
	// PasskeyReasonIPAddress 對外位址的主機名是 IP 位址
	PasskeyReasonIPAddress PasskeyUnavailableReason = "base_url_ip_address"
)

// passkeyRPDisplayName 給驗證器顯示的服務名稱（產品名稱）。
const passkeyRPDisplayName = "Custodexa"

// passkeyCeremonyTimeout 儀式的有效期，與挑戰值的存活時間相同。
const passkeyCeremonyTimeout = 5 * time.Minute

// PasskeyRelyingParty 由對外位址推導出的 passkey 設定（值型別，可安全複製）。
type PasskeyRelyingParty struct {
	// Available 目前是否可提供 passkey 的登錄與驗證
	Available bool
	// Reason 不可用的原因；可用時為空
	Reason PasskeyUnavailableReason
	// RPID 網域（主機名，小寫）；不可用時為空
	RPID string
	// Origin 唯一允許的來源（scheme://host[:port]，預設埠不寫出）；不可用時為空
	Origin string
}

// DerivePasskeyRelyingParty 由對外位址設定值推導網域、允許的來源與可用條件。
// 路徑前綴不影響網域與來源；非預設埠保留在來源中（瀏覽器比對來源時含埠），協定的預設埠不寫出。
func DerivePasskeyRelyingParty(raw string) PasskeyRelyingParty {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return PasskeyRelyingParty{Reason: PasskeyReasonNotConfigured}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return PasskeyRelyingParty{Reason: PasskeyReasonInvalid}
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return PasskeyRelyingParty{Reason: PasskeyReasonInvalid}
	}
	// IP 位址判定先於 scheme：https 加 IP 位址同樣不可用（規格只接受網域名稱）
	if net.ParseIP(host) != nil {
		return PasskeyRelyingParty{Reason: PasskeyReasonIPAddress}
	}
	isLocalhost := host == "localhost"
	switch {
	case scheme == "https":
	case scheme == "http" && isLocalhost:
	case scheme == "http":
		return PasskeyRelyingParty{Reason: PasskeyReasonNotHTTPS}
	default:
		return PasskeyRelyingParty{Reason: PasskeyReasonInvalid}
	}
	if !isLocalhost {
		if err := protocol.ValidateRPID(host); err != nil {
			return PasskeyRelyingParty{Reason: PasskeyReasonInvalid}
		}
	}
	// 來源依標準的序列化：協定的預設埠（https 443、http 80）不寫出，其他埠保留。
	// 瀏覽器送出的來源即是這個形式，明寫預設埠的設定值若原樣保留會與它比對不符
	origin := scheme + "://" + host
	if port := u.Port(); port != "" && port != defaultPortOf(scheme) {
		origin += ":" + port
	}
	return PasskeyRelyingParty{Available: true, RPID: host, Origin: origin}
}

// defaultPortOf 協定的預設埠。
func defaultPortOf(scheme string) string {
	switch scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// passkeyBaseURL 對外位址設定值（啟動時注入；測試可改變以驗證設定前後的行為）。
// 每次使用時才推導，不快取推導結果。
type passkeyBaseURL struct {
	v atomic.Value // string
}

func (p *passkeyBaseURL) set(raw string) { p.v.Store(raw) }

func (p *passkeyBaseURL) get() string {
	if s, ok := p.v.Load().(string); ok {
		return s
	}
	return ""
}

// SetPasskeyPublicBaseURL 注入對外位址設定值（組裝根於啟動時呼叫一次）。
func (s *AuthService) SetPasskeyPublicBaseURL(raw string) {
	s.passkeyBase.set(raw)
}

// PasskeyRelyingParty 目前的 passkey 設定（依當下的對外位址推導）。
func (s *AuthService) PasskeyRelyingParty() PasskeyRelyingParty {
	return DerivePasskeyRelyingParty(s.passkeyBase.get())
}

// NewPasskeyWebAuthn 依目前設定建立函式庫實例；不可用時回 ok=false。
//
// 參數（設計已定）：不要求裝置證明、不要求可發現憑證、不要求使用者驗證、簽章演算法用函式庫預設集合；
// 函式庫的到期檢查明確開啟（預設不檢查），有效期與挑戰值存活時間相同。
func (rp PasskeyRelyingParty) NewWebAuthn() (*webauthn.WebAuthn, bool, error) {
	if !rp.Available {
		return nil, false, nil
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyCeremonyTimeout, TimeoutUVD: passkeyCeremonyTimeout}
	w, err := webauthn.New(&webauthn.Config{
		RPID:                  rp.RPID,
		RPDisplayName:         passkeyRPDisplayName,
		RPOrigins:             []string{rp.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementDiscouraged,
			UserVerification: protocol.VerificationDiscouraged,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil, false, err
	}
	return w, true, nil
}

// PasskeyUsableNow 這把 passkey 在目前設定下是否可用：功能可用，且登錄當下的網域與目前網域相同。
// 清單與管理端投影以它標示「目前無法使用」。
func (rp PasskeyRelyingParty) PasskeyUsableNow(c *model.WebAuthnCredential) bool {
	return rp.Available && c != nil && c.RPID == rp.RPID
}

// UsablePasskeys 自帳號的 passkey 中篩出目前可用者（驗證選項只列這些）。
func (rp PasskeyRelyingParty) UsablePasskeys(creds []model.WebAuthnCredential) []model.WebAuthnCredential {
	out := make([]model.WebAuthnCredential, 0, len(creds))
	for i := range creds {
		if rp.PasskeyUsableNow(&creds[i]) {
			out = append(out, creds[i])
		}
	}
	return out
}
