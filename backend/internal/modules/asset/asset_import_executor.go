package asset

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"gorm.io/gorm"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/executorhost"
	"github.com/custodexa/backend/internal/model"
)

// ExecutorDeployment 回報能否由平台在主機建立帳號，與掛載、登入的資格分開。
type ExecutorDeployment struct {
	Deployable        bool    `json:"deployable"`
	DeployBlockReason *string `json:"deploy_block_reason"`
}

func executorDeployment(c *model.Credential, hasKey bool) ExecutorDeployment {
	var reason string
	switch {
	case c.SecretType == model.ChangeSecretTypePassword:
		reason = "password"
	case !hasKey:
		reason = "missing_public_key"
	case executorhost.ValidateAccountName(c.Username) != nil:
		reason = "invalid_account_name"
	default:
		return ExecutorDeployment{Deployable: true}
	}
	return ExecutorDeployment{DeployBlockReason: &reason}
}

type ImportExecutorRef struct {
	CredentialID uint   `json:"credential_id"`
	Name         string `json:"name"`
	Username     string `json:"username"`
	ExecutorDeployment
}

// ErrImportExecutorDenied 管理能力與目的節點範圍不足一律整批拒絕。
var ErrImportExecutorDenied = errors.New("匯入專用帳號需要管理權限")

func (s *AssetService) SetImportExecutor(exec *AssetExecutorService) { s.importExecutor = exec }

func requireImportFields(ctx context.Context, b *ImportBatch) error {
	fields := importRestrictedFields(b.Rows)
	for i, r := range b.Rows {
		if r.ExecutorCredentialID == nil && (i >= len(b.raw) || b.raw[i][importFieldExecutor] == "") {
			continue
		}
		if _, err := requireFieldCapabilities(ctx, []string{importFieldExecutor}); err != nil {
			return ErrImportExecutorDenied
		}
		if !slices.Contains(fields, importFieldCredentialID) {
			fields = append(fields, importFieldCredentialID)
		}
		break
	}
	_, err := requireFieldCapabilities(ctx, fields)
	return err
}

type executorNodeScope interface {
	ExecutorCoversNodes(context.Context, *gorm.DB, [][]uint) (manage, bind []bool, err error)
}

func (s *AssetService) checkExecutorNodes(ctx context.Context, db *gorm.DB, rows []ImportRowReport) error {
	if isSystemCaller(ctx) {
		return nil
	}
	var sets [][]uint
	for _, r := range rows {
		if rowHasFieldError(r, importFieldNodes) {
			continue
		}
		if r.Values.ExecutorCredentialID != nil || r.Raw[importFieldExecutor] != "" {
			sets = append(sets, r.Values.NodeIDs)
		}
	}
	if len(sets) == 0 {
		return nil
	}
	scope, ok := s.writeScope.(executorNodeScope)
	if !ok {
		return ErrAssetWriteScopePortMissing
	}
	manage, bind, err := scope.ExecutorCoversNodes(ctx, db, sets)
	if err != nil {
		return err
	}
	if len(manage) != len(sets) || len(bind) != len(sets) {
		return ErrAssetWriteScopePortMissing
	}
	if slices.Contains(manage, false) {
		return ErrImportExecutorDenied
	}
	if slices.Contains(bind, false) {
		return capabilityDenied(ErrCredentialBindForbidden, CredCapBind)
	}
	return nil
}

// 同批登入用途先收齊，避免檔案順序改變錯誤落點。交易內以鎖定後的資料重做。
func validateImportExecutors(db *gorm.DB, rows []ImportRowReport, creds map[uint]*model.Credential, scope *importScope) error {
	login := map[uint]bool{}
	var ids, versions []uint
	for _, r := range rows {
		if v := r.Values.CredentialID; v != nil && *v > 0 && *v <= math.MaxUint32 {
			login[uint(*v)] = true
		}
		if v := r.Values.ExecutorCredentialID; v != nil && *v > 0 && *v <= math.MaxUint32 {
			id := uint(*v)
			if c := creds[id]; c != nil && !scope.credOut[id] && c.Scope == model.CredentialScopeShared {
				ids = append(ids, id)
				if c.CurrentVersionID != nil {
					versions = append(versions, *c.CurrentVersionID)
				}
			}
		}
	}
	// 有專用帳號的批次也先查登入用途，避免先回報台數才發現登入憑證已被用作專用帳號。
	if len(ids) > 0 {
		for id := range login {
			if c := creds[id]; c != nil && !scope.credOut[id] && c.Scope == model.CredentialScopeShared {
				ids = append(ids, id)
			}
		}
	}
	purposes, err := credentialPurposes(db, nonZeroIDs(ids...))
	if err != nil {
		return err
	}
	facts := hostPlanFacts{versions: map[uint]hostVersionFact{}}
	if err := facts.loadVersions(db, nonZeroIDs(versions...)); err != nil {
		return err
	}
	for i := range rows {
		r := &rows[i]
		r.Resolved.Executor = nil
		if ref := r.Resolved.Credential; ref != nil && !rowHasFieldError(*r, importFieldCredentialID) && purposes[ref.ID] == model.AccountPurposeExecutor {
			r.Errors = append(r.Errors, fieldErr(importFieldCredentialID, apierror.CodeCredentialPurposeMismatch))
		}
		v := r.Values.ExecutorCredentialID
		if v == nil && r.Raw[importFieldExecutor] == "" {
			continue
		}
		// CSV 解析錯誤也遵循同一格只回第一項的規則。
		r.Errors = slices.DeleteFunc(r.Errors, func(e ImportFieldError) bool { return e.Field == importFieldExecutor })
		if r.Values.Protocol != string(model.ProtocolSSH) {
			r.Errors = append(r.Errors, fieldErr(importFieldExecutor, apierror.CodeAssetImportNotApplicable))
			continue
		}
		if v == nil || *v <= 0 || *v > math.MaxUint32 {
			r.Errors = append(r.Errors, fieldErr(importFieldExecutor, apierror.CodeAssetImportFieldFormat))
			continue
		}
		id := uint(*v)
		c := creds[id]
		var account *model.Credential
		if raw := r.Values.CredentialID; raw != nil && *raw > 0 && *raw <= math.MaxUint32 && !scope.credOut[uint(*raw)] {
			account = creds[uint(*raw)]
		}
		if scope.credOut[id] {
			c = nil
		}
		if fe := executorImportError(c, account, purposes[id], login[id]); fe.Code != "" {
			r.Errors = append(r.Errors, fe)
			continue
		}
		r.Resolved.Executor = &ImportExecutorRef{CredentialID: id, Name: credentialDisplayName(c), Username: c.Username, ExecutorDeployment: executorDeployment(c, usablePublicKey(facts.version(c.CurrentVersionID).PublicKey))}
	}
	return nil
}

func executorImportError(c, login *model.Credential, purpose string, mixed bool) ImportFieldError {
	var code apierror.ErrCode
	switch {
	case c == nil || c.Scope != model.CredentialScopeShared:
		code = apierror.CodeCredentialNotFound
	case login != nil && login.ID == c.ID:
		return executorNameConflict(c.Username)
	case purpose != model.AccountPurposeExecutor && (mixed || purpose != ""):
		code = apierror.CodeCredentialPurposeMismatch
	case assertProtocolFamilyMatch(c, &model.Asset{Protocol: model.ProtocolSSH}) != nil:
		code = apierror.CodeCredentialProtocolMismatch
	case c.SecretType != model.ChangeSecretTypePassword && c.SecretType != model.ChangeSecretTypeSSHKey:
		code = apierror.CodeExecutorSecretTypeUnsupported
	case assertNoActiveRotation(c) != nil:
		code = apierror.CodeCredentialRotationActive
	case assertCredentialConverged(nil, c) != nil:
		code = apierror.CodeCredentialOutOfSync
	case login != nil && login.Scope == model.CredentialScopeShared && login.Username == c.Username:
		return executorNameConflict(c.Username)
	default:
		return ImportFieldError{}
	}
	return fieldErr(importFieldExecutor, code)
}

func executorNameConflict(name string) ImportFieldError {
	return fieldErrP(importFieldExecutor, apierror.CodeAccountUsernameExists, map[string]any{"account": name})
}

func importExecutorTotals(db *gorm.DB, prepared []*preparedAsset) (map[uint]int, error) {
	totals := map[uint]int{}
	for _, p := range prepared {
		if id := p.executorCredentialID; id != 0 {
			totals[id]++
		}
	}
	for id, n := range totals {
		total, err := executorTotal(db, id, 0, map[uint]bool{}, n)
		if err != nil {
			return nil, err
		}
		totals[id] = total
	}
	return totals, nil
}

func (s *AssetService) importExecutorTx(ctx context.Context, tx *gorm.DB, p *preparedAsset, total int, batchRef executorJobRef) error {
	if s.importExecutor == nil {
		return fmt.Errorf("未組裝專用帳號設定服務")
	}
	var zero uint
	req := &SetExecutorRequest{Source: ExecutorSourceShared, CredentialID: p.executorCredentialID, ExpectedAccountID: &zero}
	if err := normalizeExecutorRequest(req); err != nil {
		return err
	}
	batchRef.confirmedTotal = &total
	_, err := s.importExecutor.setTx(ctx, tx, p.asset.ID, req, preparedSecret{}, &batchRef, credentialAttachRequest{})
	return err
}
