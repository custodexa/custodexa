package asset

// 資產批次匯入的寫入：整批單一交易、全有或全無。
//
// 流程（與單筆建立同一組交易內步驟，見 createPreparedTx）：
//  1. 交易外以 validateImportBatch 逐列完整驗證（與預檢同一函式）；任一列有錯即
//     回 ImportRowsInvalidError，不開交易。
//  2. 固定鎖序取鎖：名稱鎖 → treeStructMu → 交易內憑證列鎖（依憑證 id 遞增）。
//  3. 單一交易內逐列：以路徑提交的列重算節點全路徑比對、再查名稱、以鎖住的憑證列
//     完整重驗，再寫資產、預設掛載、帳號稽核、節點掛載與節點稽核。
//  4. 交易內任一列重驗失敗即整筆回滾，回 ImportStateChangedError 標出該列與原因；
//     非重驗性錯誤（查詢失敗、稽核寫不進去）同樣整筆回滾，由呼叫端以內部錯誤處理。

import (
	"context"
	"errors"
	"maps"
	"sort"

	"github.com/custodexa/backend/internal/apierror"
	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"gorm.io/gorm"
)

// importTxRowError 交易內某一列失敗（帶列索引，供回報與回滾判定）
type importTxRowError struct {
	executor bool
	index    int
	err      error
	// path 節點路徑比對失敗時的那一段路徑
	path string
}

func (e *importTxRowError) Error() string { return e.err.Error() }
func (e *importTxRowError) Unwrap() error { return e.err }

// errImportNodePathChanged 以路徑提交的列，其節點的當下全路徑與提交值不符
var errImportNodePathChanged = errors.New("節點路徑已變更")

// SetImportPreTxHookForTest 測試用：在交易外驗證通過之後、開交易之前呼叫 fn，
// 用以模擬「預檢後狀態被他人改變」。正式組裝不呼叫
func (s *AssetService) SetImportPreTxHookForTest(fn func()) {
	s.importPreTxHook = fn
}

// SetImportTxStartHookForTest 測試用：提交交易開始時（任何鎖之前）以該交易呼叫 fn，
// 用以取得提交交易的連線識別。正式組裝不呼叫
func (s *AssetService) SetImportTxStartHookForTest(fn func(tx *gorm.DB)) {
	s.importTxStartHook = fn
}

// ImportAssets 整批寫入。ctx 須帶已驗證的操作者；createdBy／createdByName 為同一操作者，
// 寫入每台資產的建立者與帳號、節點稽核列
func (s *AssetService) ImportAssets(ctx context.Context, batch *ImportBatch,
	createdBy uint, createdByName string) (*ImportResult, error) {

	if err := checkBatchSize(batch); err != nil {
		return nil, err
	}
	ctx = operatorContext(ctx, createdBy, createdByName)
	// 欄位級能力：提交時重判，不以預檢結果為授權票；任一列缺能力即整批拒絕
	if err := requireImportFields(ctx, batch); err != nil {
		return nil, err
	}
	// 掛既有憑證的列需掛載能力（與單筆建立同一判定）；任一列缺能力即整批拒絕，範圍拒絕逐列回報
	sc := &importScope{}
	if err := s.importCredentialScope(ctx, nil, sc, importCredentialIDs(batch.Rows)); err != nil {
		return nil, err
	}
	preview, prepared, err := s.validateImportBatch(ctx, batch, createdBy, createdByName, sc)
	if err != nil {
		return nil, err
	}
	if !preview.OK {
		return nil, &ImportRowsInvalidError{Preview: preview}
	}
	if s.importPreTxHook != nil {
		s.importPreTxHook()
	}

	// 固定鎖序：名稱鎖 → treeStructMu → 交易內憑證列鎖
	assetNameMu.Lock()
	defer assetNameMu.Unlock()
	treeStructMu.Lock()
	defer treeStructMu.Unlock()

	return s.commitImport(ctx, batch, createdBy, createdByName, preview, prepared)
}

// 呼叫端已持有名稱與樹結構鎖。跨行程的寫入順序由交易內的拓撲鎖與憑證列鎖保障。
func (s *AssetService) commitImport(ctx context.Context, batch *ImportBatch, createdBy uint, createdByName string, preview *ImportPreview, prepared []*preparedAsset) (*ImportResult, error) {
	attach, err := newCredentialAttachRequest(ctx)
	if err != nil {
		return nil, err
	}
	batchRef := executorJobRef{correlationID: attach.auditCorrelation()}
	for _, p := range prepared {
		if p.executorCredentialID != 0 {
			batchRef.importCount++
		}
		if p.sharedCredentialID != 0 {
			p.attachCorrelationID = attach.auditCorrelation()
		}
	}

	result := &ImportResult{AssetIDs: make([]uint, 0, len(prepared))}
	if batchRef.importCount > 0 {
		if batchRef.correlationID == "" {
			batchRef.correlationID, err = newAssetCorrelationID()
			if err != nil {
				return nil, err
			}
		}
		result.Executors = make([]*ImportExecutorRef, len(prepared))
	}
	err = database.DB.WithContext(model.AuditAttributionContext(ctx)).Transaction(func(tx *gorm.DB) error {
		if s.importTxStartHook != nil {
			s.importTxStartHook(tx)
		}
		// 拓撲序列化鎖：交易第一個動作，早於能力判定的讀取與憑證列鎖
		if err := s.lockTopologyTx(tx); err != nil {
			return err
		}
		// 交易內再判一次（寫入之前）
		if err := requireImportFields(ctx, batch); err != nil {
			return err
		}
		// 鎖後以交易內視圖重算逐列範圍（節點、憑證掛載），早於憑證列鎖；不採信預檢結果
		if err := s.recheckImportScopeTx(ctx, tx, prepared, preview.Rows); err != nil {
			return err
		}
		creds, lerr := lockImportCredentials(tx, prepared)
		if lerr != nil {
			return lerr
		}
		if result.Executors != nil {
			// 登入欄的憑證也可能在取得列鎖前變更，先重驗才可回覆整批台數。
			lk := &importLookups{credentials: creds}
			for i := range preview.Rows {
				r := &preview.Rows[i]
				r.Resolved.Credential = nil
				validateImportCredential(&r.Values, r, lk, model.ProtocolType(r.Values.Protocol), true, func(fe ImportFieldError) { r.Errors = append(r.Errors, fe) }, false)
			}
			if err := validateImportExecutors(tx, preview.Rows, creds, &importScope{}); err != nil {
				return err
			}
			for i, r := range preview.Rows {
				if len(r.Errors) > 0 {
					r.Resolved = ImportResolved{}
					return &ImportStateChangedError{Rows: []ImportRowReport{r}}
				}
				result.Executors[i] = r.Resolved.Executor
			}
		}
		totals, err := importExecutorTotals(tx, prepared)
		if err != nil {
			return err
		}
		if !maps.Equal(totals, batch.ConfirmedExecutorTotals) {
			return &ImportStateChangedError{ExecutorTotals: totals}
		}
		// 整批只推進一次，且只在有任何一台掛到節點時才需要
		anyMounted := false
		for _, p := range prepared {
			if len(p.nodeIDs) > 0 {
				anyMounted = true
				break
			}
		}
		if anyMounted {
			if err := s.beginTopologyChangeTx(tx); err != nil {
				return err
			}
		}
		var currentPaths map[uint]string
		// 實際引用既有憑證的列數與涉及的憑證（只計引用，內嵌秘密與不帶憑證的列不算）
		alerts := newImportAlerts()
		for i, p := range prepared {
			if paths := preview.Rows[i].Values.NodePaths; len(paths) > 0 {
				if currentPaths == nil {
					if currentPaths, lerr = NodePathMap(tx); lerr != nil {
						return lerr
					}
				}
				if bad, ok := nodePathsStillMatch(paths, p.nodeIDs, currentPaths); !ok {
					return &importTxRowError{index: i, err: errImportNodePathChanged, path: bad}
				}
			}
			created, cerr := s.createPreparedTx(ctx, tx, p, creds)
			if cerr != nil {
				return &importTxRowError{index: i, err: cerr}
			}
			result.AssetIDs = append(result.AssetIDs, p.asset.ID)
			if !created.accountCreated {
				result.CredentialPending++
			}
			if id := p.executorCredentialID; id != 0 {
				if err := s.importExecutorTx(ctx, tx, p, totals[id], batchRef); err != nil {
					return err
				}
			}
			if attach.active {
				if err := alerts.add(tx, created.attached, creds[p.executorCredentialID]); err != nil {
					return err
				}
			}
		}
		if err := alerts.raise(attach, s.alerts, tx, createdBy, createdByName); err != nil {
			return err
		}
		if anyMounted {
			return s.advanceTopologyVersionTx(tx)
		}
		return nil
	})
	if err != nil {
		var rowErr *importTxRowError
		if errors.As(err, &rowErr) {
			if fe, ok := importTxFieldError(rowErr); ok {
				rep := preview.Rows[rowErr.index]
				rep.Errors = []ImportFieldError{fe}
				if isImportScopeRowError(rowErr.err) {
					// 已不在範圍內：不回預檢時解析出的憑證名稱與節點路徑；回顯值自使用者原始輸入重建，
					// 不帶由路徑解析出的節點識別
					rep.Resolved.Credential = nil
					rep.Resolved.Executor = nil
					rep.Resolved.NodePaths = []string{}
					rep.Values = normalizeImportRow(batch.Rows[rowErr.index])
				}
				return nil, &ImportStateChangedError{Rows: []ImportRowReport{rep}}
			}
			return nil, rowErr.err
		}
		return nil, err
	}
	result.Created = len(result.AssetIDs)
	return result, nil
}

// preparedCredentialIDs 整批實際組裝出的共用憑證（交易內重判掛載能力的影響集合）
func preparedCredentialIDs(prepared []*preparedAsset) []uint {
	ids := make([]uint, 0, len(prepared))
	for _, p := range prepared {
		ids = append(ids, p.sharedCredentialID, p.executorCredentialID)
	}
	return nonZeroIDs(ids...)
}

// lockImportCredentials 依憑證 id 遞增取全部所指憑證的列鎖。已不存在的憑證不在
// 結果內，交給該列的重驗回報「憑證不存在」（而不是讓整批以無列號的錯誤失敗）
func lockImportCredentials(tx *gorm.DB, prepared []*preparedAsset) (map[uint]*model.Credential, error) {
	ids := preparedCredentialIDs(prepared)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make(map[uint]*model.Credential, len(ids))
	for _, id := range ids {
		cred, err := lockCredentialRow(tx, id)
		if errors.Is(err, ErrCredentialNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[id] = cred
	}
	return out, nil
}

// nodePathsStillMatch 以路徑提交的列：每段路徑在當下仍須唯一對應到預檢解析出的節點，
// 且每個節點的當下全路徑仍在提交的路徑中（節點被改名或搬移即不符）。回傳第一段對不上的路徑
func nodePathsStillMatch(paths []string, nodeIDs []uint, current map[uint]string) (string, bool) {
	want := make(map[uint]bool, len(nodeIDs))
	for _, id := range nodeIDs {
		want[id] = true
	}
	submitted := make(map[string]bool, len(paths))
	for _, p := range paths {
		submitted[p] = true
		var match []uint
		for id, cp := range current {
			if cp == p {
				match = append(match, id)
			}
		}
		if len(match) != 1 || !want[match[0]] {
			return p, false
		}
	}
	for _, id := range nodeIDs {
		if !submitted[current[id]] {
			return current[id], false
		}
	}
	return "", true
}

// importTxFieldError 交易內重驗失敗 → 列錯誤。只有「預檢後狀態被改變」這一類可對應到
// 某一欄；其餘（查詢失敗、稽核寫入失敗）回 false，由呼叫端以內部錯誤處理
func importTxFieldError(e *importTxRowError) (ImportFieldError, bool) {
	if errors.Is(e.err, errImportNodePathChanged) {
		return fieldErrP(importFieldNodes, apierror.CodeAssetImportNodePath, map[string]any{"path": e.path}), true
	}
	// 交易內範圍重算：範圍外與不存在同形（路徑指定回使用者填的路徑，id 指定回節點不存在）
	if errors.Is(e.err, errImportNodeUnavailable) {
		if e.path != "" {
			return fieldErrP(importFieldNodes, apierror.CodeAssetImportNodePath, map[string]any{"path": e.path}), true
		}
		return fieldErr(importFieldNodes, apierror.CodeAssetNodeNotFound), true
	}
	if errors.Is(e.err, errImportNodeRequired) {
		return fieldErr(importFieldNodes, apierror.CodeAssetNodeRequired), true
	}
	if errors.Is(e.err, errImportCredentialUnavailable) {
		if e.executor {
			return fieldErr(importFieldExecutor, apierror.CodeCredentialNotFound), true
		}
		return fieldErr(importFieldCredentialID, apierror.CodeCredentialNotFound), true
	}
	if _, isTag := tagValidationCodeOf(e.err); isTag {
		return ImportFieldError{}, false
	}
	return importFieldErrorFor(e.err)
}
