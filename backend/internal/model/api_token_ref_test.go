package model

import (
	"context"
	"testing"
)

// 帶 token 標示的稽核列，於入庫匯流點補上該次請求的識別與來源位址：三種 context 來源都補、
// 寫入端已帶值的欄位不覆寫、列上的標示與 context 不是同一把 token 時不補、親自操作的請求不動。

func tokenReqCtx(id uint, name string, o RequestOrigin) context.Context {
	ctx := WithRequestCredential(context.Background(), RequestCredentialAPIToken)
	ctx = WithAPITokenRef(ctx, APITokenRef{ID: id, Name: name})
	return WithRequestOrigin(ctx, o)
}

func TestAttributeAuditFromContextFillsRequestOrigin(t *testing.T) {
	origin := RequestOrigin{RequestID: "req-1", ClientIP: "192.0.2.10"}
	tok := func(id uint, name string) (*uint, *string) { return &id, &name }

	cases := []struct {
		name           string
		ctx            context.Context
		row            AuditLog
		wantToken      uint // 0＝不應帶標示
		wantID, wantIP string
	}{
		{"請求 context", tokenReqCtx(7, "ci", origin), AuditLog{}, 7, "req-1", "192.0.2.10"},
		{"只帶歸因標示的 context", AuditAttributionContext(tokenReqCtx(7, "ci", origin)), AuditLog{}, 7, "req-1", "192.0.2.10"},
		{"操作者組出的稽核請求脈絡", WithAuditRequest(context.Background(), AuditRequest{
			UserID: 3, Username: "admin", RequestID: "req-2", ClientIP: "192.0.2.20", APITokenID: 7, APITokenName: "ci"}),
			AuditLog{}, 7, "req-2", "192.0.2.20"},
		{"寫入端已標上同一把 token", WithAuditRequest(context.Background(), AuditRequest{
			UserID: 3, Username: "admin", RequestID: "req-2", ClientIP: "192.0.2.20", APITokenID: 7, APITokenName: "ci"}),
			func() AuditLog { a := AuditLog{}; a.APITokenID, a.APITokenName = tok(7, "ci"); return a }(), 7, "req-2", "192.0.2.20"},
		{"寫入端已帶的值不覆寫", tokenReqCtx(7, "ci", origin),
			AuditLog{RequestID: "own-req", ClientIP: "198.51.100.5"}, 7, "own-req", "198.51.100.5"},
		{"只缺請求識別時只補請求識別", tokenReqCtx(7, "ci", origin),
			AuditLog{ClientIP: "198.51.100.5"}, 7, "req-1", "198.51.100.5"},
		{"列上的標示與 context 不同把 token", tokenReqCtx(7, "ci", origin),
			func() AuditLog { a := AuditLog{}; a.APITokenID, a.APITokenName = tok(9, "other"); return a }(), 9, "", ""},
		{"親自操作的稽核請求脈絡", WithAuditRequest(context.Background(), AuditRequest{
			UserID: 3, Username: "admin", RequestID: "req-3", ClientIP: "192.0.2.30"}), AuditLog{}, 0, "", ""},
		{"親自操作的請求 context", WithRequestOrigin(context.Background(), origin), AuditLog{}, 0, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			row := c.row
			attributeAuditFromContext(&row, c.ctx)
			var got uint
			if row.APITokenID != nil {
				got = *row.APITokenID
			}
			if got != c.wantToken {
				t.Fatalf("token 標示 = %d，應為 %d", got, c.wantToken)
			}
			if row.RequestID != c.wantID || row.ClientIP != c.wantIP {
				t.Errorf("request_id=%q client_ip=%q，應為 %q %q", row.RequestID, row.ClientIP, c.wantID, c.wantIP)
			}
		})
	}
}

// TestAuditBeforeCreateFillsOriginBeforeStamp 入庫匯流點先補值再蓋章：蓋章時看到的列已帶請求識別與來源位址。
func TestAuditBeforeCreateFillsOriginBeforeStamp(t *testing.T) {
	var seenID, seenIP string
	SetAuditCreateHooks(func(a *AuditLog) { seenID, seenIP = a.RequestID, a.ClientIP }, nil)
	t.Cleanup(func() { SetAuditCreateHooks(nil, nil) })

	db := newRoleAuditDB(t)
	ctx := WithAuditRequest(context.Background(), AuditRequest{
		UserID: 3, Username: "admin", RequestID: "req-stamp", ClientIP: "192.0.2.40", APITokenID: 7, APITokenName: "ci"})
	if err := db.WithContext(ctx).Create(&AuditLog{Action: ActionCreate, Resource: ResourceUser,
		Status: StatusSuccess, Username: "system"}).Error; err != nil {
		t.Fatal(err)
	}
	if seenID != "req-stamp" || seenIP != "192.0.2.40" {
		t.Errorf("蓋章時的 request_id=%q client_ip=%q，應已補上 req-stamp 192.0.2.40", seenID, seenIP)
	}
}

// TestWithAuditAttribution 背景工作只帶歸因標示：綁上交易時再轉換一次仍在，但不算一次 API token 請求。
func TestWithAuditAttribution(t *testing.T) {
	base := WithBackgroundInitiator(context.Background(), 3, "admin")
	ctx := WithAuditAttribution(base, APITokenRef{ID: 7, Name: "ci", RequestID: "old-req", ClientIP: "192.0.2.10"})
	for name, c := range map[string]context.Context{"原標示": ctx, "轉換一次": AuditAttributionContext(ctx),
		"轉換兩次": AuditAttributionContext(AuditAttributionContext(ctx))} {
		row := AuditLog{}
		attributeAuditFromContext(&row, c)
		if row.APITokenID == nil || *row.APITokenID != 7 || row.APITokenName == nil || *row.APITokenName != "ci" {
			t.Errorf("%s：標示不見了", name)
		}
		if row.RequestID != "" || row.ClientIP != "" {
			t.Errorf("%s：請求已經結束，不補請求識別與來源位址", name)
		}
		if _, ok := APITokenRefFrom(c); ok {
			t.Errorf("%s：被當成 API token 請求", name)
		}
	}
	if id, ok := BackgroundInitiatorFrom(ctx); !ok || id != 3 {
		t.Error("背景發起者不見了")
	}
	if _, ok := BackgroundInitiatorFrom(AuditAttributionContext(ctx)); ok {
		t.Error("歸因 context 帶了標示以外的值")
	}
	for _, ref := range []APITokenRef{{}, {ID: 7}, {Name: "ci"}} {
		if WithAuditAttribution(base, ref) != base {
			t.Errorf("無效的標示 %+v 改了 ctx", ref)
		}
	}
	// 請求自己的 token 優先於沿用的標示
	row := AuditLog{}
	attributeAuditFromContext(&row, AuditAttributionContext(WithAuditAttribution(tokenReqCtx(9, "own", RequestOrigin{}), APITokenRef{ID: 7, Name: "ci"})))
	if row.APITokenID == nil || *row.APITokenID != 9 {
		t.Error("請求自己的 token 要優先")
	}
}

func TestAPITokenRefColumns(t *testing.T) {
	id, name := (APITokenRef{ID: 7, Name: "ci"}).Columns()
	if got := APITokenRefOfColumns(id, name); got.ID != 7 || got.Name != "ci" {
		t.Errorf("往返後 = %+v", got)
	}
	for _, ref := range []APITokenRef{{}, {ID: 7}, {Name: "ci"}} {
		if id, name := ref.Columns(); id != nil || name != nil {
			t.Errorf("%+v 留下半套", ref)
		}
	}
	empty := ""
	if APITokenRefOfColumns(nil, name) != (APITokenRef{}) || APITokenRefOfColumns(id, nil) != (APITokenRef{}) || APITokenRefOfColumns(id, &empty) != (APITokenRef{}) {
		t.Error("半套的欄位要當成沒有標示")
	}
}
