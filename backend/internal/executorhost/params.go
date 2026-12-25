// Package executorhost 產生在 Linux 主機上建立、重新佈署與移除堡壘機專用帳號的腳本。
//
// 腳本本體是隨程式編入的固定文字，經標準輸入交給主機的 sh 以 root 執行；可變的只有開頭
// 那一段變數指定，值先在這裡以白名單驗過形狀，任何一項不符就不產生腳本。本套件不連線、
// 不讀資料庫，也不接觸任何秘密：登入帳號的密碼不進腳本，只在這裡提供送出前的檢查。
package executorhost

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/model"
)

const (
	// maxKeyLen 公鑰「型別 本體」的長度上限（16384 位元的 RSA 公鑰約 2,750 字元）
	maxKeyLen = 3072
	// maxHomeLen 家目錄長度上限，與佈署紀錄的欄寬相同
	maxHomeLen = 255
	// maxHostUID uid 上限；再往上的 4294967295 在系統呼叫中表示「不變更」，不是帳號
	maxHostUID = 4294967294
	// maxSourceItems 來源位址清單的項數上限
	maxSourceItems = 16
)

var (
	accountPattern = regexp.MustCompile(`\A[a-z_][a-z0-9_-]{0,31}\z`)
	markerPattern  = regexp.MustCompile(`\A[0-9a-f]{32}\z`)
	commentPattern = regexp.MustCompile(`\A[A-Za-z0-9._-]{1,64}\z`)
	homePattern    = regexp.MustCompile(`\A/[A-Za-z0-9/._-]*\z`)
	uidPattern     = regexp.MustCompile(`\A(0|[1-9][0-9]{0,9})\z`)
	keyBodyPattern = regexp.MustCompile(`\A[A-Za-z0-9+/]+={0,2}\z`)
)

// allowedKeyTypes 可寫到主機上的公鑰型別。
var allowedKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519:  true,
	ssh.KeyAlgoRSA:      true,
	ssh.KeyAlgoECDSA256: true,
	ssh.KeyAlgoECDSA384: true,
	ssh.KeyAlgoECDSA521: true,
}

// ParamError 某個參數的形狀不符。只帶參數名，不帶值：值可能來自主機或使用者輸入。
type ParamError struct{ Param string }

func (e *ParamError) Error() string { return "主機佈署參數的形狀不符: " + e.Param }

// ReasonCode 對應的項目原因碼。
func (e *ParamError) ReasonCode() string {
	switch e.Param {
	case "login_password":
		return model.ExecutorHostLoginSecretInvalid
	case "host_uid", "host_home":
		return model.ExecutorHostHostValueInvalid
	default:
		return model.ExecutorHostParamInvalid
	}
}

// DeployParams 建立與重新佈署的參數。兩者在主機上走同一支腳本，由主機的實際狀態決定要不要建帳號。
type DeployParams struct {
	Account string
	// Marker 佈署紀錄的標記，寫進主機帳號的註解欄
	Marker string
	// PublicKey 要寫入的公鑰，「型別 本體」兩欄，不含註解
	PublicKey string
	// KeyComment 平台為這行公鑰產生的註解
	KeyComment string
	// PreviousPublicKey 這個掛載先前寫到主機上的公鑰；沒有時為空
	PreviousPublicKey string
	// SourceRestriction 公鑰限定的來源位址，逗號分隔的正規化位址或網段；空字串表示不限定
	SourceRestriction string
	// Adopt 主機上已有同名帳號時是否接管
	Adopt bool
	// ExpectedHostUID 先前接管時記下的 uid，用於重新佈署接管過的帳號：主機上的帳號 uid 與它相同時
	// 照接管處理，不同時停下、不寫入。操作者這次明確指定接管時不帶（nil）
	ExpectedHostUID *int64
}

// RemoveParams 在主機上移除的參數，值取自佈署紀錄。
type RemoveParams struct {
	Account string
	// Origin 佈署紀錄的來源：平台建立或接管
	Origin string
	// Marker 佈署紀錄的標記，兩種來源都必填：主機帳號的註解欄等於它，就是平台建立的帳號，
	// 紀錄為接管也照平台建立的移除
	Marker string
	// HostUID、HostHome 用於紀錄為平台建立的帳號：與主機現況全部相符才刪除。
	// 尚未確認的佈署沒有這兩項紀錄（nil 與空字串），此時只憑標記；兩者要就都有，不能只有一個
	HostUID  *int64
	HostHome string
	// DeployedPublicKey 用於接管的帳號：只移除本體等於它的公鑰行
	DeployedPublicKey string
}

func (p DeployParams) validate() error {
	if err := ValidateAccountName(p.Account); err != nil {
		return err
	}
	if !markerPattern.MatchString(p.Marker) {
		return &ParamError{Param: "marker"}
	}
	if !validPublicKey(p.PublicKey) {
		return &ParamError{Param: "public_key"}
	}
	if !commentPattern.MatchString(p.KeyComment) {
		return &ParamError{Param: "key_comment"}
	}
	if p.PreviousPublicKey != "" && !validPublicKey(p.PreviousPublicKey) {
		return &ParamError{Param: "previous_public_key"}
	}
	if p.SourceRestriction != "" && !validSourceRestriction(p.SourceRestriction) {
		return &ParamError{Param: "source_restriction"}
	}
	if p.ExpectedHostUID != nil && !validHostUID(*p.ExpectedHostUID) {
		return &ParamError{Param: "host_uid"}
	}
	return nil
}

func (p RemoveParams) validate() error {
	if err := ValidateAccountName(p.Account); err != nil {
		return err
	}
	created := p.Origin == model.ExecutorHostOriginCreated
	if !created && p.Origin != model.ExecutorHostOriginAdopted {
		return &ParamError{Param: "origin"}
	}
	// 兩種來源都驗每一個欄位：該來源用得到的必須有值；用不到的可以留空，帶了值就同樣要合形狀
	if !markerPattern.MatchString(p.Marker) {
		return &ParamError{Param: "marker"}
	}
	if p.HostUID != nil && !validHostUID(*p.HostUID) || created && p.HostUID == nil && p.HostHome != "" {
		return &ParamError{Param: "host_uid"}
	}
	if p.HostHome != "" || created && p.HostUID != nil {
		if err := ValidateHostHome(p.HostHome); err != nil {
			return err
		}
	}
	if (!created || p.DeployedPublicKey != "") && !validPublicKey(p.DeployedPublicKey) {
		return &ParamError{Param: "deployed_public_key"}
	}
	return nil
}

// ValidateAccountName 專用帳號名的形狀。
func ValidateAccountName(name string) error {
	if !accountPattern.MatchString(name) {
		return &ParamError{Param: "account"}
	}
	return nil
}

func validHostUID(uid int64) bool { return uid >= 0 && uid <= maxHostUID }

// ParseHostUID 主機回報的 uid：驗過形狀才轉成數字。保存之前必須先經過這裡。
func ParseHostUID(raw string) (int64, error) {
	if !uidPattern.MatchString(raw) {
		return 0, &ParamError{Param: "host_uid"}
	}
	uid, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || uid > maxHostUID {
		return 0, &ParamError{Param: "host_uid"}
	}
	return uid, nil
}

// ValidateHostHome 主機回報的家目錄。保存之前必須先經過這裡；回填進腳本前會再驗一次。
func ValidateHostHome(home string) error {
	if len(home) > maxHomeLen || !homePattern.MatchString(home) {
		return &ParamError{Param: "host_home"}
	}
	return nil
}

// ValidateLoginPassword 登入帳號的密碼能否以一列經標準輸入送出。含換行、歸位或空字元時不得撥號：
// 換行之後的內容會排在腳本之前，由 root 的殼層讀到。
func ValidateLoginPassword(password []byte) error {
	if bytes.ContainsAny(password, "\n\r\x00") {
		return &ParamError{Param: "login_password"}
	}
	return nil
}

// validPublicKey 「型別 本體」恰兩欄、型別在允許清單內，且本體解得出同型別的公鑰。
func validPublicKey(key string) bool {
	if len(key) > maxKeyLen {
		return false
	}
	keyType, body, ok := strings.Cut(key, " ")
	if !ok || !allowedKeyTypes[keyType] || !keyBodyPattern.MatchString(body) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return false
	}
	parsed, err := ssh.ParsePublicKey(raw)
	return err == nil && parsed.Type() == keyType
}

// validSourceRestriction 逐項為標準寫法的 IP 位址或網段。寫法不標準的項目可能讓主機端
// 把整份清單視為無效而拒絕這把鑰匙，所以只收與標準字串完全相同者。
func validSourceRestriction(list string) bool {
	items := strings.Split(list, ",")
	if len(items) > maxSourceItems {
		return false
	}
	for _, item := range items {
		if !validSourceItem(item) {
			return false
		}
	}
	return true
}

func validSourceItem(item string) bool {
	if strings.Contains(item, "/") {
		prefix, err := netip.ParsePrefix(item)
		return err == nil && prefix.Bits() > 0 && prefix.Masked().String() == item && plainAddr(prefix.Addr())
	}
	addr, err := netip.ParseAddr(item)
	return err == nil && addr.String() == item && plainAddr(addr)
}

// plainAddr 不帶區域識別，也不是以 IPv6 形式表示的 IPv4：SSH 服務把後者的連線來源記成 IPv4，
// 這種寫法的清單項目不會與任何連線相符。
func plainAddr(addr netip.Addr) bool { return addr.Zone() == "" && !addr.Is4In6() }
