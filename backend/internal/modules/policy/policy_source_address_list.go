package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// PolicyListSourceAddresses 清單格式：以逗號分隔的 IPv4、IPv6 位址或網段。
const PolicyListSourceAddresses = "source_address_list"

// sourceAddressListMaxItems 來源位址清單的項數上限。
const sourceAddressListMaxItems = 16

// ipv4InIPv6Bits IPv6 形式的 IPv4 位址中，IPv4 部分之前的位元數。
const ipv4InIPv6Bits = 96

// normalizeSourceAddressList 來源位址清單的正規化與逐項驗證。
//
// 各項去首尾空白、略過空項；每項須為 IPv4 或 IPv6 的位址，或以前綴長度表示的網段。
// 拒絕：主機名、萬用字元、否定式（`!` 開頭）、帶區域識別（`%`）的位址、前綴長度為 0 的網段
// （形同不限，畫面卻會顯示已限定）、主機位元不為零的網段（例如 10.0.0.1/24：主機端處理
// 網段清單時可能使整份清單失效）。前導零等有歧義的寫法由標準解析拒絕。
//
// IPv6 形式的 IPv4（`::ffff:a.b.c.d`）改寫成一般的 IPv4：主機端看到的連線來源是一般寫法，
// 照原樣存入的項目永遠比不中。網段的前綴長度減 96，短於 96 的涵蓋 IPv4 以外的位址，拒絕。
//
// 存入的是標準寫法：位址與網段取標準字串（IPv6 為壓縮小寫），前綴長度等於位址長度的網段
// 記為單一位址；去重後保留先後次序。正規化後只含十六進位字元、`.`、`:`、`/`，可直接
// 填入主機端公鑰行的來源限制。空值合法，代表沒有設定清單。
func normalizeSourceAddressList(def *PolicyDef, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range strings.Split(v, ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		norm, err := normalizeSourceAddress(item)
		if err != nil {
			return "", &PolicyInvalidValueError{Key: def.Key, Reason: err.Error()}
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	if len(out) > sourceAddressListMaxItems {
		return "", &PolicyInvalidValueError{
			Key:    def.Key,
			Reason: fmt.Sprintf("位址數 %d 超過上限 %d", len(out), sourceAddressListMaxItems),
		}
	}
	return strings.Join(out, ","), nil
}

// normalizeSourceAddress 單項位址或網段的驗證與標準寫法。
func normalizeSourceAddress(item string) (string, error) {
	if strings.Contains(item, "%") {
		return "", fmt.Errorf("%q 不可帶區域識別", item)
	}
	if strings.Contains(item, "/") {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return "", fmt.Errorf("%q 不是合法的 IP 網段", item)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < ipv4InIPv6Bits {
				return "", fmt.Errorf("%q 是 IPv6 形式的 IPv4 網段，前綴長度不可短於 %d", item, ipv4InIPv6Bits)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-ipv4InIPv6Bits)
		}
		if prefix.Bits() == 0 {
			return "", fmt.Errorf("%q 的前綴長度不可為 0", item)
		}
		if prefix.Masked() != prefix {
			return "", fmt.Errorf("%q 的主機位元不為零（網段應寫成 %s）", item, prefix.Masked())
		}
		if prefix.IsSingleIP() {
			return prefix.Addr().String(), nil
		}
		return prefix.String(), nil
	}
	addr, err := netip.ParseAddr(item)
	if err != nil {
		return "", fmt.Errorf("%q 不是合法的 IP 位址", item)
	}
	return addr.Unmap().String(), nil
}

// ListItemCount 逗號分隔清單的項數（略過空項）。供稽核記錄清單型政策的前後項數。
func ListItemCount(value string) int {
	n := 0
	for _, item := range strings.Split(value, ",") {
		if strings.TrimSpace(item) != "" {
			n++
		}
	}
	return n
}
