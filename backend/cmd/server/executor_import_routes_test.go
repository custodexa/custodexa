package main

import (
	"context"
	"testing"

	"github.com/custodexa/backend/internal/modules/authz"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type importTestScope struct {
	allowAllAssetWriteScope
	allowed bool
}

func (s *importTestScope) ExecutorCoversNodes(_ context.Context, _ *gorm.DB, sets [][]uint) ([]bool, []bool, error) {
	out := make([]bool, len(sets))
	for i := range sets {
		out[i] = s.allowed
	}
	return out, out, nil
}

func TestImportExecutorFieldRoutes(t *testing.T) {
	const body = `{"rows":[{"name":"srv","host":"example.invalid","protocol":"ssh","executor_credential_id":33}]}`
	for _, path := range []string{"/api/v1/assets/import/preview", "/api/v1/assets/import"} {
		e := newFieldCapEnv(t)
		s := &importTestScope{}
		e.assets.SetAssetWriteScopePort(s)
		create, bind, manage := authz.PermAssetCreate, authz.PermCredentialBind, authz.PermAssetExecutorManage
		code, denied := e.call(customPrincipal(create, bind), "POST", path, body)
		require.Equal(t, 403, code, denied)
		require.Contains(t, denied, `"field":"executor_credential_id"`)
		require.NotNil(t, e.lastDenial)
		code, other := e.call(customPrincipal(create, bind, manage), "POST", path, body)
		require.Equal(t, 403, code)
		require.JSONEq(t, denied, other)
		code, other = e.call(customPrincipal(create, manage), "POST", path, body)
		require.Equal(t, 403, code)
		require.NotContains(t, other, "executor_credential_id")
		code, other = e.call(customPrincipal(create), "POST", path, body)
		require.Equal(t, 403, code)
		require.JSONEq(t, denied, other)
		code, other = e.call(customPrincipal(create), "POST", path, `{"rows":[{"name":"srv","host":"example.invalid","protocol":"ssh"}]}`)
		require.Contains(t, []int{200, 201}, code, other)
	}
}
