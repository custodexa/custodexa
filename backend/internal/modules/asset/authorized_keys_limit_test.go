package asset

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/branding"
	"github.com/custodexa/backend/internal/model"
)

const limitTail = "# END-OF-COMMENT\n"

// limitContent 剛好 size 位元組的公鑰檔：第一行是帶選項的舊公鑰，中間填滿註解，最後一行是 limitTail。
// short 為真時填充是多行短註解，否則是單一長行。
func limitContent(oldLine string, size int, short bool) string {
	head := optFrom + " " + oldLine + "\n"
	pad, fill := size-len(head)-len(limitTail), ""
	if short {
		fill = strings.Repeat("# "+strings.Repeat("x", 125)+"\n", pad/128-1)
	}
	return head + fill + "#" + strings.Repeat("x", pad-len(fill)-2) + "\n" + limitTail
}

// limitPath 一條輪替路徑：跑一輪並回傳是否成功與失敗原因；retry 是同一條路徑失敗之後的重試。
type limitPath struct {
	comment    bool // 新公鑰行帶有平台的註解
	exclusive  bool
	run, retry func(t *testing.T, f *keyFixture) (bool, string)
}

func limitPaths() map[string]limitPath {
	single := func(strategy string) func(*testing.T, *keyFixture) (bool, string) {
		return func(t *testing.T, f *keyFixture) (bool, string) {
			rec := f.single(t, strategy)
			return rec.Status == model.ChangeSecretSuccess, rec.Error
		}
	}
	member := func(t *testing.T, f *keyFixture) (bool, string) {
		var m model.CredentialRotationMember
		require.NoError(t, f.db.Order("id DESC").First(&m).Error)
		return m.State == model.CredentialMemberApplied, m.LastError
	}
	retry := func(t *testing.T, f *keyFixture) (bool, string) {
		var m model.CredentialRotationMember
		require.NoError(t, f.db.Order("id DESC").First(&m).Error)
		require.NoError(t, f.rotations.RunMember(adminCtx(), m.RotationID, m.ID))
		return member(t, f)
	}
	return map[string]limitPath{
		"逐帳號":  {comment: true, run: single(""), retry: single("")},
		"清空重寫": {comment: true, exclusive: true, run: single(model.KeyStrategyExclusive), retry: single(model.KeyStrategyExclusive)},
		"整組":   {run: func(t *testing.T, f *keyFixture) (bool, string) { f.group(t); return member(t, f) }, retry: retry},
		"拆分": {run: func(t *testing.T, f *keyFixture) (bool, string) {
			var account model.AssetAccount
			require.NoError(t, f.db.First(&account, f.accountID).Error)
			require.NoError(t, f.db.Model(&model.Credential{}).Where("id = ?", account.CredentialID).
				Updates(map[string]any{"scope": model.CredentialScopeShared, "secret_type": model.ChangeSecretTypeSSHKey, "name": "shared-key"}).Error)
			_, err := f.rotations.Detach(adminCtx(), account.CredentialID, f.accountID, DetachCredentialRequest{Source: DetachSourceRandom})
			var failed *CredentialDetachFailedError
			require.True(t, err == nil || errors.As(err, &failed), "%v", err)
			return member(t, f)
		}, retry: retry},
	}
}

// line 這條路徑寫出的公鑰行格式（選項之後的部分），同一條路徑每一輪都一樣長。
func (p limitPath) line(f *keyFixture, key string) string {
	if !p.comment {
		return key
	}
	return fmt.Sprintf("%s "+branding.Slug+"-change-secret-%d-%d", key, f.assetID, f.accountID)
}

// seed 把主機上的公鑰檔換成 size 位元組，現用公鑰在第一行；回傳內容與檢查「主機完全沒有被寫入」的函式。
func (p limitPath) seed(t *testing.T, f *keyFixture, size int, short bool) (string, func()) {
	t.Helper()
	key := f.currentKey(t)
	content := limitContent(p.line(f, key), size, short)
	require.Len(t, content, size)
	f.server.seedAuthorizedKeys(content)
	path := filepath.Join(f.server.homeDir, authorizedKeysName)
	stat := func(name string) os.FileInfo {
		info, err := os.Stat(name)
		require.NoError(t, err)
		return info
	}
	before, dir := stat(path), stat(filepath.Dir(path))
	return content, func() {
		t.Helper()
		after := stat(path)
		assert.True(t, os.SameFile(before, after) && before.ModTime().Equal(after.ModTime()), "檔案被換過或寫過")
		assert.True(t, dir.ModTime().Equal(stat(filepath.Dir(path)).ModTime()), "目錄裡建過暫存檔")
		assert.True(t, content == readAuthorizedKeysFile(t, f.server), "公鑰檔內容變了")
		entries, err := os.ReadDir(filepath.Dir(path))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "留下暫存檔")
		assert.Equal(t, key, f.currentKey(t), "平台上的憑證換了版本")
	}
}

func TestKeyRotationFileSizeLimit(t *testing.T) {
	const limit = authorizedKeysLimit
	added := func(p limitPath, f *keyFixture) int { return len(optFrom+" "+p.line(f, f.oldKey)) + 1 }
	for name, p := range limitPaths() {
		for shape, short := range map[string]bool{"單一長行": false, "多短行": true} {
			t.Run(name+"／"+shape, func(t *testing.T) {
				start := func(t *testing.T) *keyFixture {
					return newKeyFixture(t, func(old string) string { return old + "\n" })
				}
				// rejected 停在寫入之前；檔案縮小之後同一條路徑重試會成功
				rejected := func(size int, reason string) func(*testing.T) {
					return func(t *testing.T) {
						f := start(t)
						if size < 0 {
							size = limit - added(p, f) + 1
						}
						_, untouched := p.seed(t, f, size, short)
						ok, got := p.run(t, f)
						assert.False(t, ok)
						assert.Equal(t, reason, got)
						untouched()
						old := f.currentKey(t)
						p.seed(t, f, 4096, short)
						ok, got = p.retry(t, f)
						require.True(t, ok, got)
						assert.NotEqual(t, old, f.currentKey(t))
						assert.Equal(t, []string{optFrom}, optionsOf(readAuthorizedKeysFile(t, f.server), f.currentKey(t)))
					}
				}
				t.Run("超過上限一個位元組", rejected(limit+1, model.ChangeSecretReasonAuthorizedKeysReadFailed))
				t.Run("遠超過上限", rejected(limit+4096, model.ChangeSecretReasonAuthorizedKeysReadFailed))
				if p.exclusive {
					t.Run("剛好上限，寫出的只有新行", func(t *testing.T) {
						f := start(t)
						p.seed(t, f, limit, short)
						ok, reason := p.run(t, f)
						require.True(t, ok, reason)
						assert.Equal(t, optFrom+" "+p.line(f, f.currentKey(t))+"\n", readAuthorizedKeysFile(t, f.server))
					})
					return
				}
				t.Run("剛好上限，加不下新行", rejected(limit, model.ChangeSecretReasonAuthorizedKeysWriteFailed))
				t.Run("加上新行後多一個位元組", rejected(-1, model.ChangeSecretReasonAuthorizedKeysWriteFailed))
				t.Run("加上新行後剛好上限", func(t *testing.T) {
					f := start(t)
					content, _ := p.seed(t, f, limit-added(p, f), short)
					ok, reason := p.run(t, f)
					for round := 1; ; round++ {
						require.True(t, ok, "第 %d 輪：%s", round, reason)
						_, rest, _ := strings.Cut(content, "\n")
						want := rest + optFrom + " " + p.line(f, f.currentKey(t)) + "\n"
						require.True(t, want == readAuthorizedKeysFile(t, f.server), "第 %d 輪後的內容不對", round)
						if round == 2 || name == "拆分" { // 拆分之後已是獨立憑證，不會再拆一次
							return
						}
						content = optFrom + " " + p.line(f, f.currentKey(t)) + "\n" + rest
						f.server.seedAuthorizedKeys(content)
						ok, reason = p.run(t, f)
					}
				})
			})
		}
	}
}

// 寫到剛好上限之後驗證新鑰失敗：還原也是一次寫入，檔案回到動作前的每一個位元組。
func TestKeyRotationRestoresAtSizeLimit(t *testing.T) {
	for name, p := range limitPaths() {
		if name == "拆分" || name == "整組" { // 還原只有一份實作，另兩條路徑的失敗處置由其他測試涵蓋
			continue
		}
		t.Run(name, func(t *testing.T) {
			f := newKeyFixture(t, func(old string) string { return old + "\n" })
			size := authorizedKeysLimit
			if !p.exclusive {
				size -= len(optFrom+" "+p.line(f, f.oldKey)) + 1
			}
			content, _ := p.seed(t, f, size, true)
			f.server.mu.Lock()
			f.server.authorizedKeys = func() string { return content }
			f.server.mu.Unlock()
			ok, reason := p.run(t, f)
			assert.False(t, ok)
			assert.Equal(t, model.ChangeSecretReasonKeyVerifyFailedRestored, reason)
			assert.True(t, content == readAuthorizedKeysFile(t, f.server), "沒有還原成原文")
		})
	}
}

// 新鑰匙寫到剛好上限、刪舊鑰之前停下：補驗證不讀寫公鑰檔，照樣提交；下一輪加不下新行，在寫入之前停住。
func TestKeyRotationVerifyLaterAtSizeLimit(t *testing.T) {
	p := limitPaths()["整組"]
	f := newKeyFixture(t, func(old string) string { return old + "\n" })
	content, _ := p.seed(t, f, authorizedKeysLimit-len(optFrom+" "+f.oldKey)-1, true)
	f.onPrune(func() string { return model.ChangeSecretReasonAuthzUnavailable })
	require.Equal(t, model.CredentialMemberChangedUnverified, f.group(t))
	ok, reason := p.retry(t, f)
	require.True(t, ok, reason)
	want := content + optFrom + " " + f.currentKey(t) + "\n"
	require.Len(t, want, authorizedKeysLimit)
	require.True(t, want == readAuthorizedKeysFile(t, f.server))

	f.rotations.keyApplier = applySSHKeyOnTargetChecked
	key := f.currentKey(t)
	ok, reason = p.run(t, f)
	assert.False(t, ok)
	assert.Equal(t, model.ChangeSecretReasonAuthorizedKeysWriteFailed, reason)
	assert.Equal(t, key, f.currentKey(t))
	assert.True(t, want == readAuthorizedKeysFile(t, f.server))
}
