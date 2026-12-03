package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/custodexa/backend/pkg/crypto"
	"github.com/stretchr/testify/assert"
)

// TestAuthMiddleware_RejectsTOTPBindScope 補綁驗證器 App 的憑證不得存取一般 API
// （與 pending、enrollment 同受 scoped token deny-by-default 保護）。
func TestAuthMiddleware_RejectsTOTPBindScope(t *testing.T) {
	jwtSecret := "test-secret"
	r := setupAuthTestRouter(jwtSecret)

	mgr := crypto.NewJWTManager(jwtSecret, time.Minute)
	bindToken, err := mgr.GenerateScopedToken(1, "admin", "a@example.com", "admin", crypto.ScopeMFATOTPBind, 15*time.Minute, crypto.AuthContext{})
	assert.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+bindToken)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "AUTH_SCOPED_TOKEN_DENIED")
}
