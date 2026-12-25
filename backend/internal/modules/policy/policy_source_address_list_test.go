package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/executorhost"
)

func TestExecutorSourceAddressesPolicy(t *testing.T) {
	def := findDef(PolicyExecutorSourceAddresses)
	if def == nil {
		t.Fatal("政策鍵未定義")
	}
	if def.Type != PolicyTypeText || def.Default != "" || def.ListFormat != PolicyListSourceAddresses {
		t.Fatalf("定義不符：%+v", def)
	}
	ok := []struct{ name, in, want string }{
		{"空值＝沒有清單", "", ""},
		{"只有空白與逗號", " , , ", ""},
		{"單一 IPv4 位址", "192.0.2.10", "192.0.2.10"},
		{"IPv4 網段", "10.20.0.0/16", "10.20.0.0/16"},
		{"單一 IPv6 位址取壓縮小寫", "2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
		{"IPv6 網段", "2001:db8:ab00::/40", "2001:db8:ab00::/40"},
		{"前綴等於位址長度記為單一位址", "198.51.100.7/32,2001:db8::5/128", "198.51.100.7,2001:db8::5"},
		{"首尾空白與空項", "  192.0.2.10 ,, 10.0.0.0/8 ,", "192.0.2.10,10.0.0.0/8"},
		{"去重保留先後（含寫法不同的同一位址）", "10.0.0.0/8,192.0.2.1,10.0.0.0/8,192.0.2.1/32", "10.0.0.0/8,192.0.2.1"},
		{"恰 16 項", addrsN(16), addrsN(16)},
		{"IPv6 形式的 IPv4 位址", "::ffff:192.0.2.10", "192.0.2.10"},
		{"IPv6 形式的 IPv4 位址（十六進位、大寫）", "::FFFF:C000:20A", "192.0.2.10"},
		{"IPv6 形式的 IPv4 網段", "::ffff:10.0.0.0/104", "10.0.0.0/8"},
		{"IPv6 形式的 IPv4 網段（前綴等於位址長度）", "::ffff:192.0.2.10/128", "192.0.2.10"},
		{"IPv6 形式與一般寫法去重", "10.0.0.0/8,::ffff:10.0.0.0/104,192.0.2.1,::ffff:192.0.2.1", "10.0.0.0/8,192.0.2.1"},
	}
	for _, c := range ok {
		t.Run(c.name, func(t *testing.T) {
			got, err := normalizePolicyValue(def, c.in)
			if err != nil {
				t.Fatalf("不應拒絕：%v", err)
			}
			if got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
	bad := []struct{ name, in string }{
		{"主機名", "bastion.example.com"},
		{"萬用字元", "10.0.0.*"},
		{"萬用字元（全部）", "*"},
		{"否定式", "!10.0.0.0/8"},
		{"IPv4 網段主機位元不為零", "10.0.0.1/24"},
		{"IPv6 網段主機位元不為零", "2001:db8::1/64"},
		{"IPv4 前綴長度 0", "0.0.0.0/0"},
		{"IPv6 前綴長度 0", "::/0"},
		{"前綴長度超出", "10.0.0.0/33"},
		{"帶區域識別", "fe80::1%eth0"},
		{"帶區域識別的 IPv6 形式 IPv4", "::ffff:192.0.2.10%eth0"},
		{"帶區域識別的網段", "fe80::%eth0/64"},
		{"帶區域識別的單一位址網段", "::ffff:192.0.2.10%eth0/128"},
		{"IPv6 形式的 IPv4 網段短於 96", "::ffff:0.0.0.0/95"},
		{"IPv6 形式的 IPv4 網段遠短於 96", "::ffff:10.0.0.0/80"},
		{"IPv6 形式的 IPv4 網段恰為 96（等於前綴長度 0）", "::ffff:0.0.0.0/96"},
		{"IPv6 形式的 IPv4 網段主機位元不為零", "::ffff:10.0.0.1/104"},
		{"前導零", "010.0.0.1"},
		{"以空白分隔", "10.0.0.1 10.0.0.2"},
		{"引號", `"10.0.0.1"`},
		{"夾雜一項不合法", "10.0.0.0/8,bad-host"},
		{"17 項", addrsN(17)},
	}
	for _, c := range bad {
		t.Run("拒絕/"+c.name, func(t *testing.T) {
			if got, err := normalizePolicyValue(def, c.in); err == nil {
				t.Fatalf("%q 應被拒絕，實得 %q", c.in, got)
			}
		})
	}
	t.Run("IPv6 形式的 IPv4 網段短於 96 的原因指出前綴長度", func(t *testing.T) {
		for _, in := range []string{"::ffff:0.0.0.0/95", "::ffff:10.0.0.0/80"} {
			if _, err := normalizePolicyValue(def, in); err == nil || !strings.Contains(err.Error(), "不可短於 96") {
				t.Errorf("%q 的原因 = %v", in, err)
			}
		}
	})
	t.Run("正規化後只含主機端允許的字元", func(t *testing.T) {
		got, err := normalizePolicyValue(def, "2001:DB8::A:1, 192.0.2.0/24 ,10.1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Trim(got, "0123456789abcdef.:/,") != "" {
			t.Fatalf("正規化結果含允許以外的字元：%q", got)
		}
	})
	// 存得進政策的值不可以到佈署時才被拒：用同一組輸入，把存入後的每一項與整份清單交給主機端的參數驗證
	t.Run("存入後的值都能通過主機端參數驗證", func(t *testing.T) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		accepted := func(sources string) error {
			_, err := executorhost.BuildDeploy(executorhost.DeployParams{
				Account: "exec", Marker: strings.Repeat("0", 32), KeyComment: "c", SourceRestriction: sources,
				PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
			})
			return err
		}
		stored, refused := 0, 0
		inputs := []string{"2001:db8::ffff:192.0.2.1", "64:ff9b::192.0.2.1", "::192.0.2.1", "::/90", "::1", "fe80::/10", "::fffe:0:0/95", "0.0.0.0", "255.255.255.255/32"}
		for _, c := range ok {
			inputs = append(inputs, c.in)
		}
		for _, c := range bad {
			inputs = append(inputs, c.in)
		}
		for _, in := range inputs {
			got, err := normalizePolicyValue(def, in)
			if err != nil || got == "" {
				refused++
				continue
			}
			stored++
			for _, value := range append(strings.Split(got, ","), got) {
				if err := accepted(value); err != nil {
					t.Errorf("%q 存成 %q，其中 %q 主機端不收：%v", in, got, value, err)
				}
			}
			if again, err := normalizePolicyValue(def, got); err != nil || again != got {
				t.Errorf("存入後再正規化應不變：%q → %q（%v）", got, again, err)
			}
		}
		if stored < 15 || refused < 15 {
			t.Fatalf("對測的輸入太少：存入 %d、拒絕 %d", stored, refused)
		}
	})
	t.Run("項數", func(t *testing.T) {
		for in, want := range map[string]int{"": 0, " , ": 0, "10.0.0.1": 1, "10.0.0.1,10.0.0.0/8, 2001:db8::1": 3} {
			if got := ListItemCount(in); got != want {
				t.Errorf("ListItemCount(%q) = %d, want %d", in, got, want)
			}
		}
	})
}

func addrsN(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	return strings.Join(parts, ",")
}
