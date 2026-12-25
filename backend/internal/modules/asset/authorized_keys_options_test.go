package asset

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

const (
	optFrom  = `from="10.0.0.0/8,192.0.2.7"`
	optMixed = `restrict,pty,` + optFrom + `,environment="NOTE=a \"b, c\" ssh-ed25519 AAAAquoted"`
	optUser  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP0000000000000000000000000000000000000000 user-own-key"
)

// keyFixture 一台真的 SFTP 靶機，帳號以金鑰登入，公鑰檔內容由測試指定（old 換成舊公鑰行）。
type keyFixture struct {
	*csFixture
	oldKey    string
	rotations *CredentialRotationService
}

func newKeyFixture(t *testing.T, content func(old string) string) *keyFixture {
	t.Helper()
	f := &keyFixture{csFixture: setupChangeSecretFixture(t, "root", "oldpass123")}
	require.NoError(t, f.db.AutoMigrate(&model.CredentialRotation{}, &model.CredentialRotationMember{},
		&model.CredentialJobAuthorization{}, &model.ExecutorHostProvision{}))
	priv, line := testKeyPair(t, "custodexa-exec")
	f.oldKey = keyMaterial(line)
	f.server.seedAuthorizedKeys(content(line))
	require.NoError(t, f.assets.UpdatePrivateKey(f.assetID, f.accountID, "root", priv))
	f.rotations = NewCredentialRotationService(f.db, f.assets, f.candidates, f.hostKeys, f.assets.crypto,
		audit.NewTxSink(), newAllowAllAuthorizer()).WithSystemAlertSink(newFakeAlertSink())
	return f
}

// single 逐帳號路徑，strategy 為空＝預設策略。
func (f *keyFixture) single(t *testing.T, strategy string) model.ChangeSecretRecord {
	t.Helper()
	recs := f.runner.RunPlan(f.plan(t, func(p *model.ChangeSecretPlan) {
		p.SecretType, p.KeyStrategy = model.ChangeSecretTypeSSHKey, strategy
	}))
	require.Len(t, recs, 1)
	return recs[0]
}

// group 整組輪替路徑，回傳成員最後的狀態。
func (f *keyFixture) group(t *testing.T) string {
	t.Helper()
	var account model.AssetAccount
	require.NoError(t, f.db.First(&account, f.accountID).Error)
	require.NoError(t, f.db.Model(&model.Credential{}).Where("id = ?", account.CredentialID).Update("secret_type", model.ChangeSecretTypeSSHKey).Error)
	rot, err := f.rotations.Start(adminCtx(), account.CredentialID, StartRotationRequest{})
	require.NoError(t, err)
	require.NoError(t, f.rotations.Run(adminCtx(), rot.ID))
	var m model.CredentialRotationMember
	require.NoError(t, f.db.Where("rotation_id = ?", rot.ID).First(&m).Error)
	return m.State
}

func (f *keyFixture) currentKey(t *testing.T) string {
	t.Helper()
	var account model.AssetAccount
	require.NoError(t, f.db.First(&account, f.accountID).Error)
	key, err := effectivePublicKey(f.db, &account)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	return key
}

// optionsOf 公鑰檔中這把鑰匙各行型別之前的內容，依出現次序。
func optionsOf(content, key string) (out []string) {
	for _, l := range strings.Split(content, "\n") {
		if i := strings.LastIndex(l, key); i >= 0 {
			out = append(out, strings.TrimSpace(l[:i]))
		}
	}
	return out
}

func TestKeyRotationKeepsLineOptions(t *testing.T) {
	for _, opt := range []string{optFrom, optMixed} {
		content := func(old string) string { return optUser + "\n" + opt + " " + old + "\n" }
		t.Run("逐帳號／"+opt, func(t *testing.T) {
			f := newKeyFixture(t, content)
			rec := f.single(t, "")
			require.Equal(t, model.ChangeSecretSuccess, rec.Status, rec.Error)
			final := readAuthorizedKeysFile(t, f.server)
			require.NotEqual(t, f.oldKey, f.currentKey(t))
			assert.Equal(t, []string{opt}, optionsOf(final, f.currentKey(t)))
			assert.NotContains(t, final, f.oldKey)
			assert.Contains(t, final, optUser+"\n")
		})
		t.Run("清空重寫／"+opt, func(t *testing.T) {
			f := newKeyFixture(t, content)
			rec := f.single(t, model.KeyStrategyExclusive)
			require.Equal(t, model.ChangeSecretSuccess, rec.Status, rec.Error)
			final := readAuthorizedKeysFile(t, f.server)
			assert.Equal(t, []string{opt}, optionsOf(final, f.currentKey(t)))
			assert.Equal(t, 1, strings.Count(final, "\n"), "只剩新的一行")
		})
		t.Run("整組／"+opt, func(t *testing.T) {
			f := newKeyFixture(t, content)
			require.Equal(t, model.CredentialMemberApplied, f.group(t))
			final := readAuthorizedKeysFile(t, f.server)
			assert.Equal(t, []string{opt}, optionsOf(final, f.currentKey(t)))
			assert.NotContains(t, final, f.oldKey)
		})
	}
}

// 沒有舊行、舊行沒有選項：寫出的內容與沿用選項之前逐位元組相同。
func TestKeyRotationWithoutOptionsUnchanged(t *testing.T) {
	const newLine, old = "ssh-ed25519 AAAAnew c-1", "ssh-ed25519 AAAAold"
	for name, tc := range map[string]struct{ content, previous, next string }{
		"沒有檔案":     {"", old, newLine + "\n"},
		"沒有舊鑰":     {optFrom + " " + old + "\n", "", optFrom + " " + old + "\n" + newLine + "\n"},
		"舊行不在":     {"# 註解\n\n" + optUser, old, "# 註解\n\n" + optUser + "\n" + newLine + "\n"},
		"舊行沒有選項":   {old + " x\n\n\n" + optUser + "\n", old, old + " x\n\n\n" + optUser + "\n" + newLine + "\n"},
		"新鑰已在檔案裡":  {newLine + "\n" + old + "\n", old, newLine + "\n" + old + "\n"},
		"別把鑰匙有選項":  {optFrom + " " + optUser + "\n" + old + "\n", old, optFrom + " " + optUser + "\n" + old + "\n" + newLine + "\n"},
		"舊行兩種都沒選項": {old + " a\n" + old + " b\n", old, old + " a\n" + old + " b\n" + newLine + "\n"},
	} {
		lines := inheritKeyOptions(tc.content, newLine, tc.previous)
		assert.Equal(t, []string{newLine}, lines, name)
		assert.Equal(t, tc.next, addKeyLines(tc.content, lines), name)
	}
}

func TestSplitKeyLine(t *testing.T) {
	const key = "ssh-ed25519 AAAAkey"
	for line, want := range map[string][2]string{
		key:                                           {"", key},
		"  " + key + " c\r":                           {"", key},
		"\t" + key + " from=\"x\" ssh-rsa BBBB":       {"", key},
		"ecdsa-sha2-nistp256 AAAA c":                  {"", "ecdsa-sha2-nistp256 AAAA"},
		"sk-ssh-ed25519@openssh.com AAAA":             {"", "sk-ssh-ed25519@openssh.com AAAA"},
		optFrom + " \t " + key + " c":                 {optFrom, key},
		optMixed + " " + key + " c":                   {optMixed, key},
		`command="ssh-keygen -l" ` + key:              {`command="ssh-keygen -l"`, key},
		`command=" ssh-rsa QUOTED " ` + key:           {`command=" ssh-rsa QUOTED "`, key},
		`command="a \" ssh-rsa QUOTED",pty ` + key:    {`command="a \" ssh-rsa QUOTED",pty`, key},
		`command="a\\" ssh-rsa QUOTED" ` + key:        {`command="a\\" ssh-rsa QUOTED"`, key},
		`environment="A=1",environment="B= 2" ` + key: {`environment="A=1",environment="B= 2"`, key},
		// SSH 服務讀不出鑰匙的行：不是金鑰行，不動它
		"":                                 {},
		"# " + key:                         {},
		"no-pty":                           {},
		`from="10.0.0.1 ` + key:            {},
		`from="a", pty ` + key:             {},
		`command="ssh-rsa QUOTED"`:         {},
		`command="ssh-rsa QUOTED" "` + key: {},
		"ssh-ed25519":                      {},
	} {
		options, got := splitKeyLine(line)
		assert.Equal(t, want, [2]string{options, got}, line)
		assert.Equal(t, want[1], keyMaterial(line), line)
	}
}

// 新鑰匙驗證不過：檔案回到動作前的每一個位元組。
func TestKeyRotationRestoresExactContent(t *testing.T) {
	for _, strategy := range []string{model.KeyStrategyAppendReplace, model.KeyStrategyExclusive} {
		t.Run(strategy, func(t *testing.T) {
			var original string
			f := newKeyFixture(t, func(old string) string {
				original = "# 註解\n\n" + optMixed + "  " + old + "\n" + optUser + "\n\n\n"
				return original
			})
			f.server.mu.Lock()
			f.server.authorizedKeys = func() string { return original }
			f.server.mu.Unlock()
			rec := f.single(t, strategy)
			assert.Equal(t, model.ChangeSecretReasonKeyVerifyFailedRestored, rec.Error)
			assert.Equal(t, original, readAuthorizedKeysFile(t, f.server))
		})
	}
}

// provisions 為本台與另一台各建一筆佈署紀錄，公鑰都是舊的那一把；回傳讀取兩筆現值的函式。
func (f *keyFixture) provisions(t *testing.T) func() (own, other string) {
	t.Helper()
	require.NoError(t, f.db.Model(&model.AssetAccount{}).Where("id = ?", f.accountID).Update("purpose", model.AccountPurposeExecutor).Error)
	ids := []uint{f.accountID, f.accountID + 1000}
	for _, id := range ids {
		require.NoError(t, f.db.Create(&model.ExecutorHostProvision{AssetAccountID: id, Origin: model.ExecutorHostOriginAdopted,
			Marker: strings.Repeat("a", 32), State: model.ExecutorHostStateDeployed, DeployedPublicKey: f.oldKey}).Error)
	}
	return func() (string, string) {
		var keys [2]string
		for i, id := range ids {
			prov, err := findHostProvision(f.db, id)
			require.NoError(t, err)
			keys[i] = prov.DeployedPublicKey
		}
		return keys[0], keys[1]
	}
}

// onPrune 在刪舊鑰之前的重驗時呼叫 hook；回傳非空原因碼即在那裡停下。
func (f *keyFixture) onPrune(hook func() string) {
	f.rotations.keyApplier = func(ctx context.Context, exec rotationExecutor, rt rotationTarget, tgt changeSecretTarget,
		oldPassword, oldPrivateKey, newPrivate []byte, newLine, previousLine, strategy string,
		onDelivered func() error, recheck func(string) string) error {
		return applySSHKeyOnTargetChecked(ctx, exec, rt, tgt, oldPassword, oldPrivateKey, newPrivate, newLine, previousLine,
			strategy, onDelivered, func(stage string) string {
				if stage == dispatchStageKeyPrune {
					return hook()
				}
				return recheck(stage)
			})
	}
}

// 整組輪替成功後，佈署紀錄的公鑰就是主機上的那一把；別台的紀錄不動。
func TestKeyRotationUpdatesDeployedKey(t *testing.T) {
	seed := func(old string) string { return optFrom + " " + old + "\n" }
	t.Run("成功", func(t *testing.T) {
		f := newKeyFixture(t, seed)
		read := f.provisions(t)
		require.Equal(t, model.CredentialMemberApplied, f.group(t))
		own, other := read()
		assert.Equal(t, f.currentKey(t), own)
		assert.Contains(t, readAuthorizedKeysFile(t, f.server), own)
		assert.Equal(t, f.oldKey, other)
	})
	t.Run("沒有佈署紀錄", func(t *testing.T) {
		f := newKeyFixture(t, seed)
		require.Equal(t, model.CredentialMemberApplied, f.group(t))
		var n int64
		require.NoError(t, f.db.Model(&model.ExecutorHostProvision{}).Count(&n).Error)
		assert.Zero(t, n)
	})
	t.Run("還沒有記過公鑰", func(t *testing.T) {
		f := newKeyFixture(t, seed)
		read := f.provisions(t)
		require.NoError(t, f.db.Model(&model.ExecutorHostProvision{}).Where("asset_account_id = ?", f.accountID).Update("deployed_public_key", "").Error)
		require.Equal(t, model.CredentialMemberApplied, f.group(t))
		own, _ := read()
		assert.Empty(t, own)
	})
	t.Run("更新失敗不影響輪替", func(t *testing.T) {
		f := newKeyFixture(t, seed)
		read, fired := f.provisions(t), 0
		require.NoError(t, f.db.Callback().Update().Before("gorm:update").Register("fail_provision", func(tx *gorm.DB) {
			if _, ok := tx.Statement.Model.(*model.ExecutorHostProvision); ok {
				fired++
				_ = tx.AddError(errors.New("injected"))
			}
		}))
		require.Equal(t, model.CredentialMemberApplied, f.group(t))
		require.Equal(t, 1, fired)
		own, _ := read()
		assert.Equal(t, f.oldKey, own)
		assert.NotEqual(t, f.oldKey, f.currentKey(t))
		// 下一次輪替補上
		require.NoError(t, f.db.Callback().Update().Remove("fail_provision"))
		require.Equal(t, model.CredentialMemberApplied, f.group(t))
		own, _ = read()
		assert.Equal(t, f.currentKey(t), own)
	})
	t.Run("舊行沒刪成時紀錄留著舊的", func(t *testing.T) {
		f := newKeyFixture(t, seed)
		read := f.provisions(t)
		tmp := filepath.Join(f.server.homeDir, authorizedKeysName+".ot-tmp")
		f.onPrune(func() string { require.NoError(t, os.MkdirAll(filepath.Join(tmp, "x"), 0o700)); return "" })
		require.Equal(t, model.CredentialMemberApplied, f.group(t))
		require.NoError(t, os.RemoveAll(tmp))
		own, _ := read()
		assert.Equal(t, f.oldKey, own)
		final := readAuthorizedKeysFile(t, f.server)
		assert.Contains(t, final, f.oldKey)
		assert.Contains(t, final, f.currentKey(t))
		// 再輪替一次：最早那一行仍在主機上，紀錄繼續指著它
		f.rotations.keyApplier = applySSHKeyOnTargetChecked
		require.Equal(t, model.CredentialMemberApplied, f.group(t))
		own, _ = read()
		assert.Equal(t, f.oldKey, own)
		assert.Equal(t, 2, strings.Count(readAuthorizedKeysFile(t, f.server), "\n"))
	})
	t.Run("刪舊鑰之前停下、之後補驗證", func(t *testing.T) {
		f := newKeyFixture(t, seed)
		read := f.provisions(t)
		f.onPrune(func() string { return model.ChangeSecretReasonAuthzUnavailable })
		require.Equal(t, model.CredentialMemberChangedUnverified, f.group(t))
		var m model.CredentialRotationMember
		require.NoError(t, f.db.First(&m).Error)
		require.NoError(t, f.rotations.RunMember(adminCtx(), m.RotationID, m.ID))
		require.NoError(t, f.db.First(&m, m.ID).Error)
		require.Equal(t, model.CredentialMemberApplied, m.State)
		own, _ := read()
		assert.Equal(t, f.oldKey, own)
		assert.Contains(t, readAuthorizedKeysFile(t, f.server), f.oldKey)
	})
}

// 同一把舊公鑰有多行：每一種選項各沿用一行，次序相同，新鑰匙能用的範圍與舊鑰匙一樣。
func TestKeyRotationMirrorsSeveralLines(t *testing.T) {
	const other = `from="198.51.100.1",no-pty`
	f := newKeyFixture(t, func(old string) string {
		return optFrom + " " + old + "\n" + optUser + "\n" + other + " " + old + "\n" + optFrom + " " + old + " again\n"
	})
	rec := f.single(t, "")
	require.Equal(t, model.ChangeSecretSuccess, rec.Status, rec.Error)
	final := readAuthorizedKeysFile(t, f.server)
	assert.Equal(t, []string{optFrom, other}, optionsOf(final, f.currentKey(t)))
	assert.NotContains(t, final, f.oldKey)

	// 其中一行本來就沒有限制：照樣留一行沒有限制的，不多也不少
	f = newKeyFixture(t, func(old string) string { return optFrom + " " + old + "\n" + old + "\n" })
	require.Equal(t, model.CredentialMemberApplied, f.group(t))
	final = readAuthorizedKeysFile(t, f.server)
	assert.Equal(t, []string{optFrom, ""}, optionsOf(final, f.currentKey(t)))
	assert.NotContains(t, final, f.oldKey)
}

// 操作者指定的新私鑰就是現用的那一把：公鑰檔不變，之後仍登得進去。以公鑰本體判斷，註解與選項不影響。
func TestKeyRotationSameKey(t *testing.T) {
	for name, seed := range map[string]func(old string) string{
		"沒有選項": func(old string) string { return old + "\n" + optUser + "\n" },
		"有選項":  func(old string) string { return optFrom + " " + keyMaterial(old) + " 別的註解\n" },
		"兩種都有": func(old string) string { return optFrom + " " + old + "\n" + old + "\n" },
	} {
		t.Run(name, func(t *testing.T) {
			var original string
			f := newKeyFixture(t, func(old string) string { original = seed(old); return original })
			priv := f.storedPrivateKey(t)
			var account model.AssetAccount
			require.NoError(t, f.db.First(&account, f.accountID).Error)
			require.NoError(t, f.db.Model(&model.Credential{}).Where("id = ?", account.CredentialID).
				Updates(map[string]any{"scope": model.CredentialScopeShared, "secret_type": model.ChangeSecretTypeSSHKey, "name": "shared-key"}).Error)
			_, err := f.rotations.Detach(adminCtx(), account.CredentialID, f.accountID,
				DetachCredentialRequest{Source: DetachSourceCustom, PrivateKey: priv})
			require.NoError(t, err)
			require.Equal(t, f.oldKey, f.currentKey(t))
			assert.Equal(t, original, readAuthorizedKeysFile(t, f.server))
			client, err := dialSSHPrivateKey(t.Context(), f.server.addr(), f.username, []byte(f.storedPrivateKey(t)), f.server.hostKeyCallback())
			require.NoError(t, err, "輪替後仍能登入")
			_ = client.Close()
		})
	}
}

// 前一次寫入之後中斷，新公鑰已在檔案裡：不留下沒有限制的那一行，也不重複加。
func TestKeyRotationNewKeyAlreadyPresent(t *testing.T) {
	const newLine, old = "ssh-ed25519 AAAAnew c-1", "ssh-ed25519 AAAAold"
	restricted := optFrom + " " + old + "\n"
	for name, tc := range map[string][2]string{
		"沒有選項的換掉":    {restricted + newLine + "\n", restricted + optFrom + " " + newLine + "\n"},
		"已沿用的不動":     {restricted + optFrom + " " + newLine + "\n", restricted + optFrom + " " + newLine + "\n"},
		"舊的本來就有一行沒限": {restricted + old + "\n" + newLine + "\n", restricted + old + "\n" + newLine + "\n"},
		"別把沒有限制的不動":  {restricted + optUser + "\n" + newLine + "\n", restricted + optUser + "\n" + optFrom + " " + newLine + "\n"},
	} {
		assert.Equal(t, tc[1], addKeyLines(tc[0], inheritKeyOptions(tc[0], newLine, old)), name)
	}
}
