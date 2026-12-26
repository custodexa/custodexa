package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
)

// 先驗匯入不撥號，再經實際 SSH 登入流程驗證三種只能掛載的憑證。
func TestImportExecutorNoDialPG(t *testing.T) {
	e := eboEnv(t)
	svc := NewExecutorLoginCheckService(e.db, e.assets, nil, audit.NewTxSink(), nil)
	svc.scope = allowExecutorScope{}
	svc.hostKeyFor = func(HostKeyDialContext) ssh.HostKeyCallback { return ssh.InsecureIgnoreHostKey() }
	for _, name := range []string{"password", "no-key", "Upper"} {
		t.Run(name, func(t *testing.T) {
			srv := newExecSSHServer(t)
			host, port := splitHostPortT(t, srv.addr())
			req := &CreateCredentialRequest{Name: name, Username: name, ProtocolFamily: model.ProtocolFamilySSH}
			if name == "password" {
				req.Password = "fixture"
				srv.addAccount(name, req.Password, fakeSudoNopasswd).sudoersRead = true
			} else {
				private, line := testKeyPair(t, "test")
				req.PrivateKey = private
				req.SecretType = model.ChangeSecretTypeSSHKey
				pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
				require.NoError(t, err)
				acct := srv.addAccount(name, "", fakeSudoNopasswd)
				acct.key = pub
				acct.sudoersRead = true
			}
			cred, err := e.creds.Create(adminCtx(), req)
			require.NoError(t, err)
			if name == "no-key" {
				require.NoError(t, e.db.Model(&model.CredentialSecretVersion{}).Where("credential_id=?", cred.ID).Update("public_key", "").Error)
			}
			b := eboBatch(t, cred.ID, 1)
			b.Rows[0].Name = name
			b.Rows[0].Host = host
			b.Rows[0].Port = &port
			result, err := e.assets.ImportAssets(WithSystemCaller(adminCtx()), b, 1, "admin")
			require.NoError(t, err)
			require.False(t, result.Executors[0].Deployable)
			require.Empty(t, srv.authAttempts())
			require.Zero(t, srv.accepted.Load())
			require.Zero(t, e.jobCount())
			login, err := svc.Run(context.Background(), result.AssetIDs[0], checkActor)
			require.NoError(t, err)
			require.True(t, login.Success, login.Code)
			require.Positive(t, srv.accepted.Load())
		})
	}
}
