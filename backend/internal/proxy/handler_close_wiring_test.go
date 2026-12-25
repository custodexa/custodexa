package proxy

import (
	"bufio"
	"context"
	"io"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/session"
	"github.com/custodexa/backend/internal/sessionfiles"
	"github.com/custodexa/backend/pkg/crypto"
	"github.com/custodexa/backend/pkg/guacamole"
)

// 從連線入口建立的連線：客戶端不收資料、通知停住時強制結束，檔案清單與下載仍要立即結束。
// 只靠入口返回時的收尾不夠：那要等通知送完。
func TestTerminationEndsFilesWhileClientStalls(t *testing.T) {
	h, db := setupGraphicsRedeemTest(t)
	require.NoError(t, db.Model(&model.Asset{}).Where("id = ?", 1).Update("protocol", "vnc").Error)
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
	hub := sessionfiles.NewHub(sessionfiles.Config{})
	h.SetSessionFiles(hub, nil)

	// 假的圖形閘道：完成握手後不停送出資料，直到寫不出去
	gate := newFakeGuacd(t)
	addr := strings.Split(gate.ln.Addr().String(), ":")
	h.GuacdHost = addr[0]
	h.GuacdPort, _ = strconv.Atoi(addr[1])
	stalled := make(chan struct{})
	go func() {
		peer := <-gate.connCh
		defer peer.Close()
		r := bufio.NewReader(peer)
		_, _ = guacamole.ReadInstruction(r) // select
		_, _ = io.WriteString(peer, "4.args,3.1.0,8.password;")
		for range 5 { // size、audio、video、image、connect
			_, _ = guacamole.ReadInstruction(r)
		}
		_, _ = io.WriteString(peer, "5.ready,2.id;")
		body := strings.Repeat("A", 6000)
		blob := "4.blob,1.1,6000." + body + ";"
		for {
			_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := io.WriteString(peer, blob); err != nil {
				close(stalled)
				break
			}
		}
		_, _ = io.Copy(io.Discard, r)
	}()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	returned := make(chan struct{})
	router.GET("/connect", func(c *gin.Context) { defer close(returned); h.HandleConnect(c) })
	srv := httptest.NewServer(router)
	defer srv.Close()
	token, err := h.ConnectTokens.IssueConnectToken(context.Background(), ConnectGrant{UserID: 1, AssetID: 1})
	require.NoError(t, err)
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/connect?connect_token="+url.QueryEscape(token), nil)
	require.NoError(t, err)
	defer client.Close() // 從頭到尾不讀

	select {
	case <-stalled:
	case <-time.After(30 * time.Second):
		t.Fatal("寫給客戶端的一方沒有停住，後面的斷言失去前提")
	}
	var sess model.Session
	require.NoError(t, db.First(&sess).Error)
	_, live := hub.Find(sess.ID, 1)
	require.True(t, live, "連線期間應該登記著檔案清單與下載")

	terminated := make(chan struct{})
	go func() { defer close(terminated); h.Registry.Close(sess.ID) }()
	require.Eventually(t, func() bool { _, live := hub.Find(sess.ID, 1); return !live }, 5*time.Second, 10*time.Millisecond,
		"客戶端停住時，強制結束沒有立即結束檔案清單與下載")
	select {
	case <-returned:
		t.Fatal("連線入口已經返回：客戶端沒有真的停住，分不出是哪一步結束的")
	default:
	}
	client.Close()
	<-terminated
	<-returned
}
