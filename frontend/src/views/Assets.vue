<template>
  <div class="assets">
    <!-- 分角色文案：一般 user 的職能是連線不是管理 -->
    <PageHeader
      :title="showsGlobalAssets ? $t('menu.assets') : $t('menu.myAssets')"
      :description="headerDescription"
    >
      <template
        v-if="assetScopeLine && !previewActive"
        #meta
      >
        <ManageScopeLine
          :nodes="assetScopeLine.nodes"
          :not-assigned="assetScopeLine.notAssigned"
        />
      </template>
      <template #actions>
        <el-button
          v-if="canViewAssets"
          @click="fetchAssetList"
        >
          <el-icon><RefreshCw /></el-icon>
          {{ $t('common.refresh') }}
        </el-button>
        <!-- 標籤治理單獨入口：全面改名/合併/刪除 -->
        <el-button
          v-if="canUpdateAsset"
          v-preview-write
          data-test="tag-manager-entry"
          :disabled="!isSuperAdmin"
          :title="isSuperAdmin ? '' : $t('assets.tagManagerSuperAdminOnly')"
          @click="tagManagerVisible = true"
        >
          <el-icon><Tag /></el-icon>
          {{ $t('assets.tagManager') }}
        </el-button>
        <el-button
          v-if="canCreateAsset"
          v-preview-write:create
          data-test="bulk-entry"
          @click="bulkVisible = true"
        >
          <el-icon><Rows3 /></el-icon>
          {{ $t('assets.bulk.entry') }}
        </el-button>
        <el-button
          v-if="canManageExecutor"
          v-preview-write
          data-test="host-batch-entry"
          :disabled="!hostBatchIds.length"
          @click="hostWizardOpen = true"
        >
          <el-icon><Shield /></el-icon>
          {{ $t('executorHost.batch.button') }}
        </el-button>
        <el-button
          v-if="canCreateAsset"
          v-preview-write:create
          type="primary"
          @click="handleCreate"
        >
          <el-icon><Plus /></el-icon>
          {{ $t('assets.create') }}
        </el-button>
      </template>
    </PageHeader>
    <p
      v-if="canManageExecutor && !previewActive && !hostBatchIds.length"
      class="host-batch-hint"
      data-test="host-batch-hint"
    >
      {{ $t('executorHost.batch.selectFirst') }}
    </p>
    <section
      v-if="lastCreatedRequest?.items?.length"
      class="created-request"
      data-test="quick-request-result"
    >
      <a :href="`/my-requests`">{{ $t('multiRequest.task') }} #{{ lastCreatedRequest.id }} · {{ $t('multiRequest.count', { n: lastCreatedRequest.items.length }) }}</a>
      <RequestItems :request="lastCreatedRequest" />
    </section>

    <ScopedAssetsNotices
      v-if="canViewAssets && scopedViewer"
      :scope="managementScope"
      :total="pagination.total"
    />

    <!-- 搜尋與過濾 -->
    <div
      v-if="canViewAssets"
      class="filter-bar"
    >
      <el-form
        :inline="true"
        :model="filterForm"
      >
        <el-form-item :label="$t('common.search')">
          <el-input
            v-model="filterForm.search"
            :placeholder="$t('assets.searchPlaceholder')"
            clearable
            @clear="handleFilter"
            @keyup.enter="handleFilter"
          >
            <template #prefix>
              <el-icon><Search /></el-icon>
            </template>
          </el-input>
        </el-form-item>
        <el-form-item :label="$t('common.protocol')">
          <el-select
            v-model="filterForm.protocol"
            :placeholder="$t('common.all')"
            clearable
            style="width: 120px"
            @change="handleFilter"
          >
            <el-option
              label="SSH"
              value="ssh"
            />
            <el-option
              label="RDP"
              value="rdp"
            />
            <el-option
              label="VNC"
              value="vnc"
            />
            <el-option
              label="MySQL"
              value="mysql"
            />
            <el-option
              label="PostgreSQL"
              value="postgres"
            />
            <el-option
              label="Redis"
              value="redis"
            />
            <el-option
              label="SQL Server"
              value="mssql"
            />
            <el-option
              label="K8s"
              value="k8s"
            />
          </el-select>
        </el-form-item>
        <el-form-item :label="$t('common.status')">
          <el-select
            v-model="filterForm.active"
            :placeholder="$t('common.all')"
            clearable
            style="width: 120px"
            @change="handleFilter"
          >
            <el-option
              :label="$t('common.enabled')"
              :value="true"
            />
            <el-option
              :label="$t('common.disabled')"
              :value="false"
            />
          </el-select>
        </el-form-item>
        <!-- 標籤篩選：僅 admin/auditor——
             一般 user 走授權分支不支援 tags 參數（伺服端 400） -->
        <el-form-item
          v-if="showsGlobalAssets || scopedViewer"
          :label="$t('common.tags')"
          data-test="tag-filter"
        >
          <el-select
            v-model="filterForm.tags"
            multiple
            filterable
            collapse-tags
            clearable
            :placeholder="$t('common.all')"
            class="tag-filter-select"
            :filter-method="filterTagMethod"
            @change="handleFilter"
            @visible-change="resetFilterTagOptions"
          >
            <el-option
              v-for="name in visibleFilterTags"
              :key="name"
              :label="name"
              :value="name"
            />
          </el-select>
        </el-form-item>
        <el-form-item v-if="showsGlobalAssets">
          <el-switch
            v-model="filterForm.credential_pending"
            :active-text="$t('assets.filterCredentialPending')"
            data-test="filter-credential-pending"
            @change="handleFilter"
          />
        </el-form-item>
        <el-form-item>
          <el-button
            type="primary"
            @click="handleFilter"
          >
            <el-icon><Search /></el-icon>
            {{ $t('common.search') }}
          </el-button>
          <el-button @click="handleResetFilter">
            <el-icon><RefreshCw /></el-icon>
            {{ $t('common.reset') }}
          </el-button>
        </el-form-item>
        <!-- 欄位自訂齒輪：池欄找回的路 -->
        <el-form-item class="column-settings-item">
          <AssetColumnSettings
            v-model="optionalColumns"
            :pool="columnPool"
            @reset="resetColumnPrefs"
          />
        </el-form-item>
      </el-form>
    </div>

    <!-- 左樹右表：樹＝瀏覽＋授權分配主軸 -->
    <div
      v-if="canViewAssets"
      class="tree-table-layout"
    >
      <div
        class="tree-column"
        @pointerover="onTreeRowHover"
        @pointerleave="onTreeRowLeave"
        @focusin="onTreeRowHover"
        @focusout="onTreeRowLeave"
      >
        <!-- 預覽範圍：只篩選畫面，與節點樹同處一個區塊 -->
        <div
          v-if="previewActive"
          class="preview-range-bar"
          data-test="preview-range-bar"
        >
          <span class="preview-range-label">{{ $t('rolePreview.range.label') }}</span>
          <el-select
            :model-value="previewRange"
            size="small"
            clearable
            fit-input-width
            popper-class="preview-range-popper"
            :placeholder="$t('rolePreview.range.all')"
            data-test="preview-range-select"
            @change="onPreviewRangeChange"
          >
            <el-option
              v-for="n in nodeFlatList"
              :key="n.id"
              :label="n.path || n.name"
              :title="n.path || n.name"
              :value="n.id"
            />
            <template #footer>
              <span
                class="preview-range-options-note"
                data-test="preview-range-options-note"
              >{{ $t('rolePreview.range.optionsNote') }}</span>
            </template>
          </el-select>
          <span
            class="preview-range-note"
            data-test="preview-range-note"
          >{{ $t('rolePreview.range.note') }}</span>
        </div>
        <AssetNodeTree
          ref="nodeTreeRef"
          :node-drag-disabled="previewActive"
          @select="handleNodeSelect"
          @authorize="handleAuthorizeNode"
        />
      </div>

      <!-- 資產列表 -->
      <div class="list-panel">
        <!-- 節點過濾提示列：選中節點時顯示，含子樹預設開、顯式 toggle -->
        <div
          v-if="selectedNode"
          class="node-filter-bar"
        >
          <span v-if="selectedNode === 'ungrouped'">{{ $t('assets.nodeOnlyUngrouped') }}</span>
          <template v-else>
            <span>{{ $t('assets.nodePrefix', { name: selectedNode.path || selectedNode.name }) }}</span>
            <el-switch
              v-model="includeSubtree"
              :active-text="$t('assets.includeSubtree')"
              size="small"
            />
          </template>
          <el-button
            link
            type="primary"
            size="small"
            data-test="clear-scope"
            @click="clearScope"
          >
            {{ $t('executorHost.batch.clearScope') }}
          </el-button>
        </div>
        <!-- 批次動作：勾選列、搬移／加標籤／刪除對話框與整批拒絕呈現 -->
        <AssetBatchActions
          v-if="showsBatchSelection"
          :selected="selectedRows"
          :can-edit="canUpdateAsset"
          :can-delete="canDeleteAsset"
          :scoped-viewer="scopedViewer"
          :tag-names="tagNames()"
          :can-manage-executor="canManageExecutor"
          :all-count="allSelected.length"
          @clear="clearSelection"
          @refresh="fetchAssetList"
          @done="onBatchDone"
          @host-account="hostWizardOpen = true"
        />
        <SelectAllBar
          v-if="canManageExecutor && !previewActive"
          :status="selectAllStatus"
          :page-all="pageAllSelected && pagination.total > assetList.length"
          :page-count="selectedRows.length"
          :total="pagination.total"
          :count="allSelected.length"
          @select-all="selectAllResults"
          @only-page="clearSelectAll"
        />
        <el-table
          v-loading="loading"
          :data="assetList"
          style="width: 100%"
          stripe
        >
          <!-- 勾選欄：依權限點出現；列可否勾選只看伺服器旗標（帶 actions 的列），
               表頭只選目前頁 -->
          <el-table-column
            v-if="showsBatchSelection"
            width="44"
            class-name="select-col"
          >
            <template #header>
              <el-checkbox
                v-preview-write
                :model-value="pageAllSelected"
                :indeterminate="pageSomeSelected"
                :disabled="previewActive || !selectableRows.length"
                :aria-label="$t('assets.batchOps.selectAllPage')"
                data-test="select-page"
                @change="togglePage"
              />
            </template>
            <template #default="{ row }">
              <el-checkbox
                v-preview-write
                :model-value="isSelected(row)"
                :disabled="previewActive || !rowSelectable(row)"
                :aria-label="$t('assets.batchOps.selectRow')"
                data-test="row-select"
                @change="(v) => toggleRow(row, v)"
              />
            </template>
          </el-table-column>
          <el-table-column
            :label="$t('common.name')"
            min-width="200"
          >
            <template #default="{ row }">
              <div class="asset-name">
                {{ row.name }}
              </div>
              <el-tooltip
                v-if="row.description"
                :content="row.description"
                placement="top"
              >
                <div class="asset-desc">
                  {{ row.description }}
                </div>
              </el-tooltip>
            </template>
          </el-table-column>
          <!-- 協議欄：width 100＋cell padding
               6px——欄寬≠內容寬，POSTGRES chip 實測 84.2px 需內容區 ≥88px -->
          <el-table-column
            :label="$t('common.protocol')"
            width="100"
            class-name="protocol-col"
          >
            <template #default="{ row }">
              <el-tag class="ot-tag-neutral">
                {{ row.protocol.toUpperCase() }}
              </el-tag>
            </template>
          </el-table-column>
          <!-- 主機欄：截斷恆掛 tooltip；傳輸風險行內常駐標記
              （transmission-security「恆顯示」語義，不入自訂池） -->
          <el-table-column
            :label="$t('assets.host')"
            min-width="135"
          >
            <template #default="{ row }">
              <span class="host-cell">
                <el-tooltip
                  :content="`${row.host}:${row.port}`"
                  placement="top"
                >
                  <span class="host-text">{{ row.host }}:{{ row.port }}</span>
                </el-tooltip>
                <el-tooltip
                  v-if="row.transmission_risks && row.transmission_risks.length"
                  placement="top"
                >
                  <template #content>
                    <div
                      v-for="risk in row.transmission_risks"
                      :key="risk.key"
                    >
                      {{ riskLabel(risk) }}
                    </div>
                  </template>
                  <span class="host-risk">{{ $t('assets.riskCount', row.transmission_risks.length) }}</span>
                </el-tooltip>
              </span>
            </template>
          </el-table-column>
          <!-- 池欄：預設關、齒輪開啟 -->
          <el-table-column
            v-if="showCol('username')"
            prop="username"
            :label="$t('common.user')"
            width="120"
          />
          <el-table-column
            v-if="showCol('nodes') || scopedViewer"
            :label="$t('assets.nodesColumn')"
            min-width="150"
          >
            <template #default="{ row }">
              <ScopedNodeCell
                v-if="scopedViewer"
                :row="row"
              />
              <template v-else>
                <el-tooltip
                  v-if="(row.node_paths || []).length"
                  :content="row.node_paths.join($t('common.listSeparator'))"
                  placement="top"
                >
                  <span class="node-paths">{{ row.node_paths.join($t('common.listSeparator')) }}</span>
                </el-tooltip>
                <span
                  v-else
                  class="node-paths-empty"
                >{{ $t('assets.ungrouped') }}</span>
              </template>
            </template>
          </el-table-column>
          <!-- 標籤欄：chips 最多 2＋「+N」收納，
               全角色可見（一般 user 回應本就內嵌 tags） -->
          <el-table-column
            :label="$t('common.tags')"
            min-width="105"
          >
            <template #default="{ row }">
              <template v-if="assetTagList(row).length">
                <el-tag
                  v-for="tag in assetTagList(row).slice(0, 2)"
                  :key="tag"
                  size="small"
                  class="tag-chip"
                >
                  {{ tag }}
                </el-tag>
                <el-tooltip
                  v-if="assetTagList(row).length > 2"
                  :content="assetTagList(row).join($t('common.listSeparator'))"
                  placement="top"
                >
                  <el-tag
                    size="small"
                    type="info"
                  >
                    +{{ assetTagList(row).length - 2 }}
                  </el-tag>
                </el-tooltip>
              </template>
              <span
                v-else
                class="muted-dash"
              >—</span>
            </template>
          </el-table-column>
          <!-- 狀態欄：啟用＋連測縱排合併——
               連測回饋常駐可見落點（原獨立連測欄 1366 下溢出不可見）；
               僅 admin/auditor（一般 user 停用態在授權狀態 cell） -->
          <el-table-column
            v-if="showsGlobalAssets"
            :label="$t('common.status')"
            width="150"
          >
            <template #default="{ row }">
              <div class="status-stack">
                <!-- 待配憑證是待辦不是故障：中性灰，不用警示色 -->
                <div class="status-tags">
                  <el-tag
                    size="small"
                    :type="row.active ? 'success' : 'info'"
                  >
                    {{ row.active ? $t('common.enabled') : $t('common.disabled') }}
                  </el-tag>
                  <el-tag
                    v-if="row.credential_pending"
                    size="small"
                    class="ot-tag-neutral"
                    data-test="credential-pending-tag"
                  >
                    {{ $t('assets.credentialPending') }}
                  </el-tag>
                </div>
                <span
                  v-if="isTesting(row.id)"
                  class="conn-badge testing"
                >
                  <el-icon class="is-loading"><LoaderCircle /></el-icon>
                  {{ $t('assets.testing') }}
                </span>
                <!-- tooltip 傳原始數值（模板自帶 ms 單位）以保留完整值；
                   延遲缺失時退用不帶延遲的文案，不輸出破碎字串。
                   DB 協議另附「僅埠可達」註記（4.4） -->
                <el-tooltip
                  v-else-if="row.last_test_status"
                  :content="connBadgeTooltip(row)"
                  placement="top"
                >
                  <span
                    :class="['conn-badge', row.last_test_status === 'reachable' ? 'ok' : 'fail']"
                  >
                    <span class="conn-dot" />
                    {{ row.last_test_status === 'reachable' ? latencyText(row.last_test_latency_ms) : $t('assets.unreachable') }}
                  </span>
                </el-tooltip>
                <span
                  v-else
                  class="conn-badge muted"
                >-</span>
              </div>
            </template>
          </el-table-column>
          <!-- 授權狀態僅對一般使用者有自查意義；admin/auditor 恆為全權限不顯示。
               停用態優先呈現：一般 user 無狀態欄，
               停用資產不得顯示可連假象 -->
          <el-table-column
            v-if="!showsGlobalAssets && !previewActive"
            :label="$t('assets.permissionColumn')"
            width="120"
          >
            <template #default="{ row }">
              <el-tooltip
                v-if="row.active === false"
                :content="$t('assets.disabledTooltip')"
                placement="top"
              >
                <el-tag type="info">
                  {{ $t('common.stateDisabled') }}
                </el-tag>
              </el-tooltip>
              <el-tag
                v-else-if="row.permission"
                :type="getPermissionTagType(row.permission)"
              >
                {{ getPermissionText(row.permission) }}
              </el-tag>
              <el-tag
                v-else
                type="info"
              >
                {{ $t('assets.noPermission') }}
              </el-tag>
              <el-tag
                v-if="row.active !== false && row.credential_pending"
                size="small"
                class="ot-tag-neutral pending-tag"
                data-test="credential-pending-tag"
              >
                {{ $t('assets.credentialPending') }}
              </el-tag>
            </template>
          </el-table-column>
          <!-- 操作欄一律 fixed right：一般 user 欄寬總和逾 1140px，常見視窗下
             表格橫向溢寬、不 fixed 的操作欄會滑出可視範圍（macOS 隱形卷軸
             使其不可發現＝根本無法連線）。EP sticky 實作在無溢寬時
             不疊壓相鄰欄。 -->
          <el-table-column
            :label="$t('common.actions')"
            :width="canUpdateAsset || canTestAsset || canDeleteAsset || scopedViewer ? 180 : 120"
            fixed="right"
          >
            <template #default="{ row }">
              <template v-if="!previewActive">
                <!-- 連線入口三態：狀態由伺服端
                 access_state 單一事實源；按鈕僅是提示，點擊後仍以政策閘回應為準 -->
                <!-- 待配憑證：沒有任何掛載，執行期必被零帳號閘拒絕——
                 對所有角色（含 admin 的角色短路）停用連線與申請入口。
                 成因優先序：停用 > 待配憑證 > 權限 -->
                <!-- 只經管理可視的列沒有連線欄位，也就沒有連線入口 -->
                <span
                  v-if="isManagedOnly(row)"
                  data-test="no-connect-entry"
                />
                <el-tooltip
                  v-else-if="isCredentialPending(row)"
                  :content="credentialPendingTooltip"
                  placement="top"
                >
                  <span data-test="connect-credential-pending">
                    <el-button
                      type="primary"
                      size="small"
                      link
                      disabled
                    >
                      <el-icon><Cable /></el-icon>
                      {{ $t('common.connect') }}
                    </el-button>
                  </span>
                </el-tooltip>
                <el-button
                  v-else-if="isPendingRequest(row)"
                  type="warning"
                  size="small"
                  link
                  @click="showPendingInfo(row)"
                >
                  <el-icon><Clock /></el-icon>
                  {{ $t('assets.pendingBadge') }}
                </el-button>
                <el-tooltip
                  v-else-if="needsRequest(row)"
                  :content="$t('assets.needsRequestTooltip')"
                  placement="top"
                >
                  <el-button
                    v-preview-write
                    type="primary"
                    size="small"
                    link
                    @click="openApplyDialog(row)"
                  >
                    <el-icon><Pencil /></el-icon>
                    {{ $t('assets.applyConnect') }}
                  </el-button>
                </el-tooltip>
                <!-- 入口不可用時須標示真實成因：
                 停用是資產態非權限態，對所有角色（含 admin）皆不可連，先於
                 權限判定，否則停用資產會被說成「權限不足」與同列授權狀態欄矛盾 -->
                <el-tooltip
                  v-else
                  :content="connectTooltipContent(row)"
                  placement="top"
                >
                  <span>
                    <el-button
                      type="primary"
                      size="small"
                      link
                      :disabled="!canConnect(row)"
                      @click="handleConnect(row)"
                    >
                      <el-icon><Cable /></el-icon>
                      {{ $t('common.connect') }}
                    </el-button>
                  </span>
                </el-tooltip>
              </template>
              <!-- 帶 actions 的列只看伺服器旗標（不回退全域能力），並就地說明原因 -->
              <el-tooltip
                v-if="canUpdateAsset || hasActions(row)"
                :content="rowDenial(row, 'edit')"
                :disabled="!rowDenial(row, 'edit')"
                placement="top"
              >
                <span data-test="edit-wrap">
                  <el-button
                    v-preview-write
                    type="primary"
                    size="small"
                    link
                    :disabled="!rowCan(row, 'edit', canUpdateAsset)"
                    data-test="row-edit"
                    @click="handleEdit(row)"
                  >
                    <el-icon><SquarePen /></el-icon>
                    {{ $t('common.edit') }}
                  </el-button>
                </span>
              </el-tooltip>
              <el-dropdown
                v-if="canTestAsset || canDeleteAsset || hasActions(row) || inventoryEntryVisible(row) || canManageExecutor"
                trigger="click"
                @visible-change="(open) => open && canManageExecutor && openHostMenu(row)"
                @command="(cmd) => handleRowCommand(cmd, row)"
              >
                <el-button
                  v-preview-write
                  data-test="row-more"
                  size="small"
                  link
                >
                  {{ $t('common.more') }}
                  <el-icon><ChevronDown /></el-icon>
                </el-button>
                <template #dropdown>
                  <el-dropdown-menu>
                    <!-- 測試中態逐列獨立（4.3）：只禁用該列自己的入口，
                       其他列的測試入口仍可點擊並各自進入測試中態 -->
                    <el-dropdown-item
                      v-if="inventoryEntryVisible(row)"
                      command="inventory"
                      data-test="row-inventory"
                      :disabled="!inventorySupported(row)"
                    >
                      {{ $t('hostInventory.entry') }}
                      <span
                        v-if="!inventorySupported(row)"
                        class="action-reason"
                        data-test="inventory-reason"
                      >{{ $t('hostInventory.entryUnsupported') }}</span>
                    </el-dropdown-item>
                    <HostRowMenuItems
                      v-if="canManageExecutor"
                      :asset="row"
                      :status="hostMenuAsset?.id === row.id ? hostMenuStatus : 'loading'"
                      :executor="hostMenuAsset?.id === row.id ? hostMenuExecutor : null"
                    />
                    <el-dropdown-item
                      v-if="canTestAsset || hasActions(row)"
                      command="test"
                      :divided="inventoryEntryVisible(row) || canManageExecutor"
                      data-test="row-test"
                      :disabled="isTesting(row.id) || !rowCan(row, 'test_connection', canTestAsset)"
                    >
                      {{ $t('assets.testConnection') }}
                      <span
                        v-if="rowDenial(row, 'test_connection')"
                        class="action-reason"
                      >{{ rowDenial(row, 'test_connection') }}</span>
                    </el-dropdown-item>
                    <el-dropdown-item
                      v-if="canDeleteAsset || hasActions(row)"
                      command="delete"
                      data-test="row-delete"
                      :divided="canTestAsset || hasActions(row)"
                      class="dropdown-danger"
                      :disabled="!rowCan(row, 'delete', canDeleteAsset)"
                    >
                      {{ $t('common.delete') }}
                      <span
                        v-if="rowDenial(row, 'delete')"
                        class="action-reason"
                        data-test="delete-reason"
                      >{{ rowDenial(row, 'delete') }}</span>
                    </el-dropdown-item>
                  </el-dropdown-menu>
                </template>
              </el-dropdown>
            </template>
          </el-table-column>

          <template #empty>
            <EmptyState
              v-if="scopedEmpty"
              data-test="scoped-empty"
              :title="$t('assets.scopedEmptyTitle')"
              :hint="$t('assets.scopedEmptyHint')"
            />
            <EmptyState
              v-else
              :title="$t('assets.emptyTitle')"
              :hint="canCreateAsset ? $t('assets.emptyHintAdmin') : $t('assets.emptyHintUser')"
            />
          </template>
        </el-table>

        <!-- 分頁 -->
        <div class="pagination">
          <el-pagination
            v-model:current-page="pagination.page"
            v-model:page-size="pagination.page_size"
            :page-sizes="[10, 20, 50, 100]"
            :total="pagination.total"
            layout="total, sizes, prev, pager, next, jumper"
            @size-change="handleSizeChange"
            @current-change="handlePageChange"
          />
        </div>
        <p
          v-if="previewActive"
          class="preview-total-note"
          data-test="preview-asset-total"
        >
          {{ $t('rolePreview.connectNote') }}
        </p>
      </div>
    </div>

    <!-- 預覽：角色有資產檢視、操作者本人沒有。不請求資產列表，如實說明 -->
    <div
      v-if="selfCannotSee"
      class="panel"
      data-test="assets-self-cannot-see"
    >
      <EmptyState
        :title="$t('rolePreview.selfCannotSee.title')"
        :hint="$t('rolePreview.selfCannotSee.body')"
      />
    </div>

    <!-- 沒有資產檢視權限：不請求列表，說明原因與補救方式 -->
    <div
      v-if="showNoAssetView"
      class="panel"
      data-test="assets-no-view"
    >
      <EmptyState
        :title="$t('assets.noAssetViewTitle')"
        :hint="$t('assets.noAssetViewHint', { role: $t('enum.role.user.label') })"
      />
    </div>

    <!-- 新增資產：一份表單只問一次登入憑證，其餘設定收在進階選項 -->
    <el-dialog
      v-model="dialogVisible"
      :title="$t('assets.create')"
      width="560px"
      :close-on-click-modal="false"
    >
      <el-form
        ref="formRef"
        :model="form"
        :rules="formRules"
        label-position="top"
      >
        <AssetBasicFields
          :form="form"
          @update:form="Object.assign(form, $event)"
          @protocol-change="handleProtocolChange"
        />
        <AssetCredentialSection
          :model="form"
          :protocol="form.protocol"
          :windows-openssh="windowsSshEnabled"
          :asset-name="form.name"
          :private-key-error="privateKeyError"
          :dedicated-disabled="!canSetCredential"
          :dedicated-disabled-note="t('assets.editDrawer.addDedicatedNeedsCredentialCreate')"
          @update:model="Object.assign(form, $event)"
        />
        <AssetAdvancedFields
          ref="advancedRef"
          :form="form"
          :node-options="nodeSelectOptions"
          :scoped="scopedForm"
          :tag-names="visibleFormTags"
          :inherit-policy-label="inheritPolicyLabel"
          @update:form="Object.assign(form, $event)"
          @tag-change="handleFormTagChange"
          @tag-filter="formTagMethod"
          @tag-visible-change="resetFormTagOptions"
          @rotation-channel-change="handleRotationChannelChange"
          @winrm-scheme-change="handleWinrmSchemeChange"
        />
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">
          {{ $t('common.cancel') }}
        </el-button>
        <el-button
          type="primary"
          :loading="submitting"
          @click="handleSubmit"
        >
          {{ $t('common.confirm') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 批次新增：線上填寫與上傳 CSV 共用一張表，檢查通過才整批匯入 -->
    <AssetBulkDialog
      v-if="canCreateAsset"
      v-model="bulkVisible"
      :node-options="nodeSelectOptions"
      :tag-names="tagOptions.map((tag) => tag.name)"
      @imported="onBulkImported"
      @view-pending="showCredentialPending"
    />

    <!-- 編輯資產：右側抽屜，帳號表內嵌（帳號與憑證都在同一個畫面上處理完） -->
    <el-drawer
      v-model="drawerVisible"
      :title="$t('assets.editTitle')"
      size="760px"
      :close-on-click-modal="false"
      class="asset-edit-drawer"
    >
      <template #header>
        <div class="drawer-title">
          <h2>{{ $t('assets.editTitle') }}</h2>
          <span class="drawer-subtitle">{{ editSubtitle }}</span>
        </div>
      </template>
      <AssetEditDrawerContent
        ref="drawerContentRef"
        :form="form"
        :rules="formRules"
        :submitting="submitting"
        :node-options="nodeSelectOptions"
        :scoped="scopedForm"
        :tag-names="visibleFormTags"
        :inherit-policy-label="inheritPolicyLabel"
        :security-change-fields="securityChangeList"
        :can-reset-host-key="isSuperAdmin"
        :executor-asset="executorAssetSnapshot"
        :drawer-open="drawerVisible"
        :account-prefill="accountPrefill"
        @back-to-inventory="onBackToInventory"
        @update:form="Object.assign(form, $event)"
        @submit="handleSubmit"
        @cancel="drawerVisible = false"
        @changed="fetchAssetList"
        @protocol-change="handleProtocolChange"
        @tag-change="handleFormTagChange"
        @tag-filter="formTagMethod"
        @tag-visible-change="resetFormTagOptions"
        @rotation-channel-change="handleRotationChannelChange"
        @winrm-scheme-change="handleWinrmSchemeChange"
      />
    </el-drawer>

    <!-- 堡壘機專用帳號：批次精靈與列尾選單的單台對話框，送出後都到工作進度頁 -->
    <HostBatchWizard
      v-if="canManageExecutor"
      v-model="hostWizardOpen"
      :selected-ids="hostBatchIds"
      @submitted="gotoHostJob"
      @refresh-assets="fetchAssetList"
    />
    <HostSingleDialogs
      v-if="canManageExecutor && hostTarget"
      ref="hostDialogsRef"
      :key="hostTarget.asset.id"
      :asset-id="hostTarget.asset.id"
      :host="hostTarget.asset.host"
      :executor="hostTarget.executor"
      @submitted="gotoHostJob"
    />

    <!-- 主機帳號盤點：獨立抽屜，讀取跟隨資產檢視權 -->
    <HostAccountInventoryDrawer
      v-model="inventoryOpen"
      :asset-id="inventoryAssetId"
      @goto="onInventoryGoto"
      @manage="onInventoryManage"
    />

    <!-- 申請連線：填理由段送出即連；需核准段送出後等審核 -->
    <el-dialog
      v-model="applyVisible"
      :title="$t('assets.applyConnect')"
      width="480px"
      :close-on-click-modal="false"
    >
      <el-alert
        v-if="applyError"
        :title="$t('multiRequest.item', { n: 1 })"
        :description="applyError"
        type="error"
        :closable="false"
        data-test="quick-item-error"
      />
      <el-alert
        v-if="applyTarget"
        :title="applyHint"
        type="info"
        :closable="false"
        class="apply-hint"
      />
      <el-form
        ref="applyFormRef"
        :model="applyForm"
        :rules="applyFormRules"
        label-position="top"
        @submit.prevent
      >
        <el-form-item
          :label="$t('assets.applyReasonLabel')"
          prop="reason"
        >
          <el-input
            v-model="applyForm.reason"
            type="textarea"
            :rows="3"
            maxlength="1000"
            :placeholder="$t('connect.reasonPlaceholder')"
          />
        </el-form-item>
        <el-form-item :label="$t('assets.applyDuration')">
          <el-input-number
            v-model="applyForm.duration_minutes"
            :min="1"
            :max="10080"
            style="width: 100%"
          />
        </el-form-item>
        <el-form-item :label="$t('assets.applyDateStart')">
          <el-date-picker
            v-model="applyForm.date_start"
            type="datetime"
            :placeholder="$t('assets.applyImmediate')"
            style="width: 100%"
          />
        </el-form-item>
      </el-form>
      <!-- 緊急連線次入口：僅在伺服端標註可破窗時出現，
           放對話框內非列表主按鈕（防誤觸）；點擊另開確認框說明後果 -->
      <div
        v-if="applyTarget && applyTarget.break_glass_available"
        class="break-glass-entry"
      >
        <el-divider>{{ $t('common.or') }}</el-divider>
        <el-button
          v-preview-write
          type="danger"
          plain
          size="small"
          @click="openBreakGlassDialog(applyTarget)"
        >
          <el-icon><CircleAlert /></el-icon>
          {{ $t('assets.breakGlassEntry') }}
        </el-button>
        <p class="break-glass-note">
          {{ $t('assets.breakGlassNote') }}
        </p>
      </div>
      <template #footer>
        <el-button @click="applyVisible = false">
          {{ $t('common.cancel') }}
        </el-button>
        <el-button
          type="primary"
          :disabled="!applyForm.reason.trim()"
          :loading="applying"
          @click="submitApply"
        >
          {{ $t('assets.applySubmit') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 緊急連線確認：強制事由、後果白話說明 -->
    <el-dialog
      v-model="breakGlassVisible"
      :title="$t('assets.breakGlassTitle')"
      width="480px"
      :close-on-click-modal="false"
    >
      <el-alert
        v-if="breakGlassTarget"
        :title="$t('assets.breakGlassAlertTitle', { name: breakGlassTarget.name })"
        type="warning"
        :closable="false"
        class="apply-hint"
      >
        <template #default>
          {{ $t('assets.breakGlassAlertBody') }}
        </template>
      </el-alert>
      <el-form
        label-position="top"
        @submit.prevent
      >
        <el-form-item :label="$t('assets.breakGlassReasonLabel')">
          <el-input
            v-model="breakGlassReason"
            type="textarea"
            :rows="3"
            maxlength="1000"
            :placeholder="$t('assets.breakGlassReasonPlaceholder')"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="breakGlassVisible = false">
          {{ $t('common.cancel') }}
        </el-button>
        <el-button
          type="danger"
          :disabled="!breakGlassReason.trim()"
          :loading="breakGlassing"
          @click="submitBreakGlass"
        >
          {{ $t('assets.breakGlassConfirm') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 標籤治理：總覽/改名/合併/刪除 -->
    <AssetTagManager
      v-model="tagManagerVisible"
      :tags="tagOptions"
      @changed="handleTagsChanged"
    />
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, nextTick, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  Plus,
  Search,
  RefreshCw,
  SquarePen,
  Cable,
  ChevronDown,
  Clock,
  Pencil,
  CircleAlert,
  Tag,
  LoaderCircle,
  Rows3,
  Shield,
} from 'lucide-vue-next'
import { useRoute, useRouter } from 'vue-router'
import { EDIT_FOCUS_TARGETS, isWindowsFamily } from '@/constants/assetExecutor'
import { applyEditFocus } from '@/utils/editFocus'
import {
  getAssetList,
  getAsset,
  createAsset,
  updateAsset,
  deleteAsset,
  testAssetConnection,
  getAssetGroups,
  getAssetTags,
} from '@/api/assets'
import AssetTagManager from '@/components/AssetTagManager.vue'
import AssetColumnSettings from '@/components/AssetColumnSettings.vue'
import AssetBasicFields from '@/components/asset/AssetBasicFields.vue'
import AssetCredentialSection from '@/components/asset/AssetCredentialSection.vue'
import AssetAdvancedFields from '@/components/asset/AssetAdvancedFields.vue'
import AssetEditDrawerContent from '@/components/asset/AssetEditDrawerContent.vue'
import { takeManagePrefill } from '@/utils/inventoryManageHandoff'
import HostAccountInventoryDrawer from '@/components/asset/HostAccountInventoryDrawer.vue'
import AssetBulkDialog from '@/components/asset/bulk/AssetBulkDialog.vue'
import AssetBatchActions from '@/components/asset/AssetBatchActions.vue'
import { notifyHostKeyMismatchTest } from '@/components/asset/hostKeyTestNotify'
import { createAccessRequest, breakGlassConnect } from '@/api/accessRequests'
import { accessPolicyEnumLabels } from '@/utils/policyFormat'
import { ACCESS_POLICY_PERM, classifyOverrideChange } from '@/utils/accessPolicyTier'
import { confirmAccessPolicyDowngrade } from '@/utils/accessPolicyDowngradeConfirm'
import { riskLabel } from '@/utils/transportDisplay'
import { getSecurityPolicies } from '@/api/securityPolicies'
import { isDatabaseProtocol, isDBConsoleProtocol, isPasswordOnlyProtocol, PROTOCOL_DEFAULT_PORTS } from '@/utils/protocol'
import {
  WINRM_DEFAULT_PORTS,
  ROTATION_SSH_DEFAULT_PORT,
  DB_ROTATION_PROTOCOLS,
  effectiveRotationChannel,
} from '@/constants/rotationChannel'
import { needsAccessRequest, isAccessPending } from '@/utils/asset-access'
import { confirmDestructive } from '@/utils/confirm'
import { securityChangeFields, pickSecurityBaseline } from '@/utils/assetSecurityChange'
import { formatDateTime } from '@/utils/format'
import { resolveApiError } from '@/api/error'
import { can, canSelf, useCapabilities } from '@/composables/useCapabilities'
import { useRolePreview } from '@/composables/useRolePreview'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'
import { showHintCard, hideHintCard } from '@/utils/previewHintCard'
import { t } from '@/i18n'
import PageHeader from '@/components/PageHeader.vue'
import ManageScopeLine from '@/components/ManageScopeLine.vue'
import { lineFromManagementScope } from '@/composables/useManageScope'
import RequestItems from '@/components/access-request/RequestItems.vue'
import EmptyState from '@/components/EmptyState.vue'
import AssetNodeTree from '@/components/AssetNodeTree.vue'
import ScopedNodeCell from '@/components/asset/ScopedNodeCell.vue'
import ScopedAssetsNotices from '@/components/asset/ScopedAssetsNotices.vue'
import HostBatchWizard from '@/components/executor-host/HostBatchWizard.vue'
import HostRowMenuItems from '@/components/executor-host/HostRowMenuItems.vue'
import HostSingleDialogs from '@/components/executor-host/HostSingleDialogs.vue'
import SelectAllBar from '@/components/executor-host/SelectAllBar.vue'
import { useRowHostMenu } from '@/composables/useRowHostMenu'
import { useSelectAllAssets } from '@/composables/useSelectAllAssets'
import { useScopedAssetsPage } from '@/composables/useScopedAssetsPage'
import { hasActions, isManagedOnly, actionAllowed, actionDenial } from '@/utils/scopedAssets'


// 資料狀態
const loading = ref(false)
const assetList = ref([])
const pagination = reactive({
  page: 1,
  page_size: 20,
  total: 0,
})

// 過濾表單
// 一般 user 的授權過濾由伺服端強制，前端不再自帶參數
const filterForm = reactive({
  search: '',
  protocol: '',
  active: '',
  tags: [],
  // 只看待配憑證（僅 admin／auditor；一般 user 帶此參數伺服端 400）
  credential_pending: false,
})

// 標籤：清單供篩選/表單/治理共用；
// 下拉過濾大小寫不敏感（Element Plus 預設過濾大小寫敏感，需自訂）
const tagManagerVisible = ref(false)
const tagOptions = ref([])
const visibleFilterTags = ref([])
const visibleFormTags = ref([])

const tagNames = () => tagOptions.value.map((t) => t.name)
const ciFilterTags = (query) => {
  const q = (query || '').toLowerCase()
  if (!q) return tagNames()
  return tagNames().filter((n) => n.toLowerCase().includes(q))
}
const filterTagMethod = (q) => {
  visibleFilterTags.value = ciFilterTags(q)
}
const formTagMethod = (q) => {
  visibleFormTags.value = ciFilterTags(q)
}
const resetFilterTagOptions = () => {
  visibleFilterTags.value = tagNames()
}
const resetFormTagOptions = () => {
  visibleFormTags.value = tagNames()
}

const assetTagList = (row) => (row.tags ? row.tags.split(',').filter(Boolean) : [])

// 欄位自訂：池按角色、localStorage 角色分域
// versioned key（同瀏覽器交替登入不互汙）、壞值容錯回預設
const optionalColumns = ref([])
const columnPool = computed(() => {
  if (showsGlobalAssets.value) {
    return [
      { key: 'username', label: t('common.user') },
      { key: 'nodes', label: t('assets.nodesColumn') },
    ]
  }
  return [{ key: 'nodes', label: t('assets.nodesColumn') }]
})
// 欄位偏好的儲存鍵沿用既有的 admin／auditor／user 三種字串（升級後仍讀得到原本的選欄），
// 改由能力類別決定：全域檢視且可編輯資產＝admin、僅全域檢視＝auditor、其餘＝user
const columnRoleKey = () =>
  showsGlobalAssets.value ? (canUpdateAsset.value ? 'admin' : 'auditor') : 'user'
const columnStorageKey = () => `ot-assets-columns-${columnRoleKey()}-v1`

const showCol = (key) => optionalColumns.value.includes(key)

const loadColumnPrefs = () => {
  try {
    const raw = localStorage.getItem(columnStorageKey())
    if (!raw) return
    const parsed = JSON.parse(raw)
    if (!Array.isArray(parsed)) return
    const validKeys = columnPool.value.map((c) => c.key)
    optionalColumns.value = parsed.filter((k) => validKeys.includes(k))
  } catch {
    optionalColumns.value = []
  }
}

watch(optionalColumns, (val) => {
  try {
    // 空選擇＝預設＝無偏好：移除 key（與還原預設語義一致，避免殘留 '[]'）
    if (!val.length) {
      localStorage.removeItem(columnStorageKey())
    } else {
      localStorage.setItem(columnStorageKey(), JSON.stringify(val))
    }
  } catch {
    // localStorage 不可用（隱私模式等）：欄位選擇仍生效、僅不持久
  }
})

const resetColumnPrefs = () => {
  optionalColumns.value = []
}

// 連測延遲短格式：逾 9999ms 縮顯，完整值在 tooltip
// 徽章用短格式：延遲缺失時回佔位符，
// 不得串接原始值成 `nullms`。tooltip 不得改用本函式——三語 testedAtWithLatency
// 模板已自帶 ms 單位且須呈現完整值，套用後會變成 `12msms`／`>9sms`
const latencyText = (ms) => {
  if (!Number.isFinite(ms)) {
    return '-'
  }
  return ms > 9999 ? '>9s' : `${ms}ms`
}

const loadTagOptions = async () => {
  if (!canViewAssets.value) return
  // 字典由伺服器依主體投影：全域檢視者取全庫，範圍化檢視者只取看得到的資產上的標籤
  if (!showsGlobalAssets.value && !scopedViewer.value) return
  try {
    const response = await getAssetTags()
    tagOptions.value = response.data || []
    resetFilterTagOptions()
    resetFormTagOptions()
  } catch (error) {
    console.error('取得標籤清單失敗:', error)
  }
}

// 治理操作後：標籤清單與資產列表都可能變
const handleTagsChanged = () => {
  void loadTagOptions()
  void fetchAssetList()
}

// 建立新標籤前相似確認：canonical 相等或互為包含 → 引導用既有；
// 拒絕含半形逗號的新值（in-band 注入：落庫 join 後變兩個標籤）
const handleFormTagChange = async (vals) => {
  const last = vals[vals.length - 1]
  if (!last) return
  if (last.includes(',')) {
    form.tagList = vals.filter((v) => v !== last)
    ElMessage.warning(t('assets.tagNoComma'))
    return
  }
  const names = tagNames()
  if (names.includes(last)) return
  const lower = last.toLowerCase()
  const similar = names.find(
    (n) =>
      n.toLowerCase() === lower ||
      n.toLowerCase().includes(lower) ||
      lower.includes(n.toLowerCase())
  )
  if (!similar) return
  try {
    await ElMessageBox.confirm(
      t('assets.similarTagMessage', { name: similar }),
      t('assets.similarTagTitle'),
      {
        confirmButtonText: t('assets.useExisting', { name: similar }),
        cancelButtonText: t('assets.stillCreate', { name: last }),
        type: 'warning',
      }
    )
    form.tagList = vals
      .map((v) => (v === last ? similar : v))
      .filter((v, i, arr) => arr.indexOf(v) === i)
  } catch {
    // 仍要建立——保留使用者輸入
  }
}

// 節點過濾：null＝全部、'ungrouped'＝未分組、物件＝節點；
// 含子樹預設開、顯式 toggle
const nodeTreeRef = ref(null)
const selectedNode = ref(null)
const includeSubtree = ref(true)

// 預覽範圍＝既有節點篩選的另一個入口：選了與在左樹點選該節點完全相同（同一個 select 處理），
// 範圍只存前端，不送給伺服器、不改變預覽權限集合
const findNodeById = (id) => nodeFlatList.value.find((n) => n.id === id) || null
// 由根到父的祖先 id 序列，供節點樹逐層展開到該節點
const ancestorChain = (node) => {
  const chain = []
  const seen = new Set()
  let cur = node
  while (cur && cur.parent_id && !seen.has(cur.parent_id)) {
    seen.add(cur.parent_id)
    chain.unshift(cur.parent_id)
    cur = findNodeById(cur.parent_id)
  }
  return chain
}
const onPreviewRangeChange = (id) => {
  const node = id === undefined || id === null || id === '' ? null : findNodeById(id)
  setPreviewRange(node ? node.id : null)
  nodeTreeRef.value?.highlight?.(node, node ? ancestorChain(node) : [])
  handleNodeSelect(node)
}
// 帶著預覽範圍進入本頁（先前在別頁設過）：節點清單到齊後套用一次
function applyPreviewRange() {
  if (!previewActive.value || previewRange.value === null) return
  const node = findNodeById(previewRange.value)
  if (!node) return
  nodeTreeRef.value?.highlight?.(node, ancestorChain(node))
  selectedNode.value = node
  void fetchAssetList()
}

const handleNodeSelect = (node) => {
  selectedNode.value = node
  pagination.page = 1
  void fetchAssetList()
}

// 清掉節點與篩選，回到全部資產
const clearScope = () => {
  if (previewActive.value) setPreviewRange(null)
  nodeTreeRef.value?.highlight?.(null, [])
  selectedNode.value = null
  handleResetFilter()
}

watch(includeSubtree, () => {
  if (selectedNode.value && selectedNode.value !== 'ungrouped') {
    pagination.page = 1
    void fetchAssetList()
  }
})

// 資產/節點視角授權入口：預填授權精靈客體
const router = useRouter()
const route = useRoute()
const handleAuthorizeNode = (node) => {
  router.push({ path: '/authorizations', query: { node_id: node.id, node_name: node.path || node.name } })
}

// 能力來自後端 /auth/me（見 composables/useCapabilities.js），三種語義分開：
// - showsGlobalAssets＝全域資產檢視的呈現點（ui:assets-global）：標題、欄位、篩選與標籤取用；
// - 申請呈現＝ui:self-service-actions（見 needsRequest／isPendingRequest）；
// - 連線豁免＝ui:connect-bypass（保留的超管身分），不由管理能力推得；
// - 各管理動作依各自的後端能力顯示。
const showsGlobalAssets = computed(() => can('ui:assets-global'))
// 資產列表端點要 asset:view；沒有它就不請求（含篩選、重新整理等所有呼叫點），改顯示說明
// 以此角色預覽：角色有資產檢視而操作者本人沒有時，資料以本人為上限——不請求列表，改顯示說明
const { active: previewActive, range: previewRange, setRange: setPreviewRange } = useRolePreview()
// 預覽中節點樹不能拖曳：游標停在節點列上時，在該列正下方顯示說明卡
const NODE_DRAG_CARD = 'node-drag-disabled'
const onTreeRowHover = (event) => {
  if (!previewActive.value) return
  const row = event.target?.closest?.('.tree-node-row')
  if (!row) return hideHintCard(NODE_DRAG_CARD)
  showHintCard(
    row,
    { title: t('rolePreview.disabledDrag.title'), body: t('rolePreview.disabledDrag.body') },
    NODE_DRAG_CARD
  )
}
const onTreeRowLeave = () => hideHintCard(NODE_DRAG_CARD)
watch(previewActive, (on) => {
  if (!on) hideHintCard(NODE_DRAG_CARD)
})
const selfCannotSee = computed(() => previewActive.value && can('asset:view') && !canSelf('asset:view'))
const canViewAssets = computed(() => can('asset:view') && !selfCannotSee.value)
// 能力尚未載入（整頁重新整理）時不判定「沒有權限」，等載入完成再決定要讀列表還是顯示說明
const { ready: capsReady } = useCapabilities()
const showNoAssetView = computed(() => capsReady.value && !can('asset:view'))
watch(canViewAssets, (allowed) => {
  if (!allowed) return
  void fetchAssetList()
  void loadGroups()
  void loadTagOptions()
})
const headerDescription = computed(() => {
  if (!canViewAssets.value) return ''
  return showsGlobalAssets.value
    ? t('assets.headerDescAdmin')
    : t(previewActive.value ? 'assets.headerDescUserPreview' : 'assets.headerDescUser')
})
const canCreateAsset = computed(() => can('asset:create'))
const canUpdateAsset = computed(() => can('asset:update'))
const canTestAsset = computed(() => can('asset:test'))
const canDeleteAsset = computed(() => can('asset:delete'))
// 專用帳號要帶帳號名稱，後端以憑證語義鍵或全域憑證管理任一放行；節點層的收斂由伺服器判定
const canSetCredential = computed(() => can('credential:create') || can('credential:manage'))
const bypassesConnectGate = computed(() => can('ui:connect-bypass'))
// 保留的超管身分（ui:super-admin 呈現點）：標籤治理與主機金鑰重置只給它
const isSuperAdmin = computed(() => can('ui:super-admin'))

// 新增走對話框、編輯走右側抽屜：編輯要同時處理資產與其帳號，一個對話框裝不下
const dialogVisible = ref(false)
const drawerVisible = ref(false)
const isEdit = ref(false)
const submitting = ref(false)
const formRef = ref(null)
const advancedRef = ref(null)
const drawerContentRef = ref(null)

// 兩個容器各有自己的 el-form；開著的那一個才是要驗證的那一個
const activeFormRef = () =>
  (drawerVisible.value ? drawerContentRef.value?.formRef : formRef.value)
const activeAdvancedRef = () =>
  (drawerVisible.value ? drawerContentRef.value?.advancedRef : advancedRef.value)

// 表單資料
const form = reactive({
  id: null,
  name: '',
  protocol: 'ssh',
  host: '',
  port: 22,
  // 登入憑證來源二擇一：dedicated＝這台自己一組、shared＝挑一筆共用憑證。
  // 出廠值是 dedicated——全新環境還沒有任何共用憑證可挑
  credential_mode: can('credential:create') || can('credential:manage') ? 'dedicated' : 'shared',
  credential_id: null,
  username: '',
  password: '',
  private_key: '',
  description: '',
  tags: '',
  tagList: [],
  node_ids: [],
  access_policy: '',
  active: true,
  db_name: '',
  db_tls_mode: '',
  db_ca_cert: '',
  allowed_databases: [],
  rdp_security: '',
  rdp_verify_cert: false,
  k8s_namespace: '',
  k8s_pod: '',
  k8s_container: '',
  k8s_ca_cert: '',
  k8s_insecure_skip_tls: false,
  sftp_enabled: false,
  sftp_port: 22,
  sftp_username: '',
  sftp_password: '',
  has_sftp_password: false,
  // 改密通道側車：rdp 資產顯式選 none／windows_winrm／windows_ssh；
  // ssh 資產空字串＝依協議推導 posix_ssh，開關開啟＝windows_ssh
  rotation_channel: '',
  winrm_scheme: 'https',
  winrm_port: WINRM_DEFAULT_PORTS.https,
  winrm_tls_mode: 'system',
  winrm_ca_cert: '',
  has_winrm_ca_cert: false,
  rotation_ssh_port: ROTATION_SSH_DEFAULT_PORT,
})

// 伺服端指到私鑰欄的錯誤，顯示在該欄下方；改了私鑰內容就撤掉
const privateKeyError = ref('')
watch(() => form.private_key, () => {
  privateKeyError.value = ''
})

// ssh 資產的 Windows 開關與通道欄位互為表裡
const windowsSshEnabled = computed({
  get: () => form.rotation_channel === 'windows_ssh',
  set: (on) => {
    form.rotation_channel = on ? 'windows_ssh' : ''
  },
})

// 側車回到出廠值：協議切換與通道切換都由此收口，殘值不跟著送出
const resetRotationChannel = (protocol) => {
  form.rotation_channel = protocol === 'rdp' ? 'none' : ''
  form.winrm_scheme = 'https'
  form.winrm_port = WINRM_DEFAULT_PORTS.https
  form.winrm_tls_mode = 'system'
  form.winrm_ca_cert = ''
  form.has_winrm_ca_cert = false
  form.rotation_ssh_port = ROTATION_SSH_DEFAULT_PORT
}

// 資料庫資產開啟編輯當下的有效通道：只在設為 db_native 或由 db_native 改掉時才送通道欄，
// 其餘維持「不帶欄位、伺服端不動」，經 API 設定的值不會被表單覆寫
const dbRotationChannelBaseline = ref('')

const buildDBRotationChannelPayload = () => {
  const channel = form.rotation_channel === 'db_native' ? 'db_native' : ''
  if (channel !== 'db_native' && dbRotationChannelBaseline.value !== 'db_native') return {}
  return { rotation_channel: channel }
}

const handleRotationChannelChange = () => {
  activeFormRef()?.clearValidate('winrm_ca_cert')
}

// 連線方式切換時，埠仍是另一方式的預設值（或 0）才跟著換；使用者自填的埠不動
const handleWinrmSchemeChange = (scheme) => {
  const defaults = Object.values(WINRM_DEFAULT_PORTS)
  if (form.winrm_port === 0 || defaults.includes(form.winrm_port)) {
    form.winrm_port = WINRM_DEFAULT_PORTS[scheme]
  }
  if (scheme !== 'https') {
    activeFormRef()?.clearValidate('winrm_ca_cert')
  }
}

// 側車欄位以整份送出：通道不是 WinRM 時把 WinRM 子欄送空值，讓伺服端清空殘值；
// 編輯態的 CA 憑證留空＝維持既有（不送該鍵，伺服端視為不動）
const buildRotationChannelPayload = () => {
  const payload = {}
  if (form.protocol === 'rdp') {
    payload.rotation_channel = form.rotation_channel || 'none'
  } else {
    payload.rotation_channel = form.rotation_channel === 'windows_ssh' ? 'windows_ssh' : ''
  }
  const isWinrm = payload.rotation_channel === 'windows_winrm'
  const isHttps = isWinrm && form.winrm_scheme === 'https'
  const usesCa = isHttps && form.winrm_tls_mode === 'ca'
  payload.winrm_scheme = isWinrm ? form.winrm_scheme : ''
  payload.winrm_port = isWinrm ? form.winrm_port || 0 : 0
  payload.winrm_tls_mode = isHttps ? form.winrm_tls_mode : ''
  if (!usesCa) {
    payload.winrm_ca_cert = ''
  } else if (form.winrm_ca_cert) {
    payload.winrm_ca_cert = form.winrm_ca_cert
  }
  payload.rotation_ssh_port =
    payload.rotation_channel === 'windows_ssh' && form.protocol === 'rdp'
      ? form.rotation_ssh_port || 0
      : 0
  return payload
}

// 抽屜標題列的副標：這台是誰，一眼要看得到
const editSubtitle = computed(() =>
  [form.name, (form.protocol || '').toUpperCase(), `${form.host}:${form.port}`]
    .filter(Boolean)
    .join(' · ')
)

// 表單驗證規則（computed：切語言時錯誤訊息隨當下語言）
const formRules = computed(() => ({
  node_ids: [
    {
      validator: (rule, value, callback) =>
        nodesMissing(value) ? callback(new Error(t('apiError.RULE_ASSET_NODE_REQUIRED'))) : callback(),
      trigger: 'change',
    },
  ],
  name: [{ required: true, message: t('assets.namePlaceholder'), trigger: 'blur' }],
  protocol: [{ required: true, message: t('assets.protocolPlaceholder'), trigger: 'change' }],
  host: [{ required: true, message: t('assets.ruleHostRequired'), trigger: 'blur' }],
  port: [
    { required: true, message: t('assets.rulePortRequired'), trigger: 'blur' },
    {
      type: 'number',
      min: 1,
      max: 65535,
      message: t('assets.rulePortRange'),
      trigger: 'blur',
    },
  ],
  username: [
    {
      // 僅密碼認證的協議不需使用者名稱（見 isPasswordOnlyProtocol）；
      // 挑共用憑證時帳號名來自該筆憑證，表單上根本沒有這一欄
      validator: (rule, value, callback) => {
        if (form.credential_mode === 'shared') {
          callback()
        } else if (!isPasswordOnlyProtocol(form.protocol) && !value) {
          callback(new Error(t('assets.usernamePlaceholder')))
        } else {
          callback()
        }
      },
      trigger: 'blur',
    },
  ],
  credential_id: [
    {
      validator: (rule, value, callback) => {
        if (form.credential_mode === 'shared' && !value) {
          callback(new Error(t('assets.credentialSection.sharedRequired')))
        } else {
          callback()
        }
      },
      trigger: 'change',
    },
  ],
  k8s_namespace: [
    {
      validator: (rule, value, callback) => {
        if (form.protocol === 'k8s' && !value) {
          callback(new Error(t('assets.ruleNamespaceRequired')))
        } else {
          callback()
        }
      },
      trigger: 'blur',
    },
  ],
  // 指定 CA 時 PEM 必填；編輯態已有憑證則留空＝維持，不強迫重貼
  winrm_ca_cert: [
    {
      validator: (rule, value, callback) => {
        const usesCa =
          form.protocol === 'rdp' &&
          form.rotation_channel === 'windows_winrm' &&
          form.winrm_scheme === 'https' &&
          form.winrm_tls_mode === 'ca'
        if (usesCa && !value && !(isEdit.value && form.has_winrm_ca_cert)) {
          callback(new Error(t('assets.winrmCaCertRequired')))
        } else {
          callback()
        }
      },
      trigger: 'blur',
    },
  ],
}))

// 各協議預設埠號自 utils/protocol 共用（含資料庫協議 database-protocol）

// 切換協議時帶入預設埠號（僅當埠號仍為其他協議的預設值時）
const handleProtocolChange = (protocol) => {
  const defaults = Object.values(PROTOCOL_DEFAULT_PORTS)
  if (defaults.includes(form.port)) {
    form.port = PROTOCOL_DEFAULT_PORTS[protocol] || form.port
  }
  // 改密通道綁協議：切協議即回出廠值（伺服端在協議不相容時也會清空並留痕）
  resetRotationChannel(protocol)
}

// 批次勾選：只作用於目前頁；可否勾選取自列的 actions 旗標（無旗標＝全域主體，全部可勾）
const selectedIds = ref([])
const canManageExecutor = computed(() => can('asset:executor-manage'))
const showsBatchSelection = computed(() => canUpdateAsset.value || canDeleteAsset.value || canManageExecutor.value)
// 只能管理專用帳號、不能編輯也不能刪除的人：管理範圍內的列都可勾選
const executorSelectable = (row) =>
  canManageExecutor.value && !canUpdateAsset.value && !canDeleteAsset.value &&
  actionDenial(row, 'edit')?.reason !== 'out_of_scope'
const rowSelectable = (row) =>
  actionAllowed(row, 'edit', canUpdateAsset.value) ||
  actionAllowed(row, 'delete', canDeleteAsset.value) ||
  executorSelectable(row)
const selectableRows = computed(() => assetList.value.filter(rowSelectable))
const selectedRows = computed(() =>
  assetList.value.filter((r) => selectedIds.value.includes(r.id) && rowSelectable(r))
)
const isSelected = (row) => selectedIds.value.includes(row.id)
const pageAllSelected = computed(
  () => selectableRows.value.length > 0 && selectedRows.value.length === selectableRows.value.length
)
const pageSomeSelected = computed(
  () => selectedRows.value.length > 0 && !pageAllSelected.value
)
// 「選取目前篩選結果全部」：跨頁的選取只供專用帳號的批次使用；勾選、換頁或篩選一變就作廢
const { status: selectAllStatus, assets: allSelected, run: selectAllResults, clear: clearSelectAll } =
  useSelectAllAssets((page, pageSize) => getAssetList(listParams(page, pageSize)))
const hostBatchIds = computed(() =>
  (selectAllStatus.value === 'selected' ? allSelected.value : selectedRows.value).map((r) => r.id))
const hostWizardOpen = ref(false)

const toggleRow = (row, checked) => {
  clearSelectAll()
  const rest = selectedIds.value.filter((id) => id !== row.id)
  selectedIds.value = checked ? [...rest, row.id] : rest
}
const togglePage = (checked) => {
  clearSelectAll()
  selectedIds.value = checked ? selectableRows.value.map((r) => r.id) : []
}
const clearSelection = () => {
  clearSelectAll()
  selectedIds.value = []
}
// 批次成功：列表、標籤字典與節點樹（搬移、刪除會改計數）都重載
const onBatchDone = () => {
  void fetchAssetList()
  void loadTagOptions()
  nodeTreeRef.value?.reloadTree()
}

// 目前篩選條件的查詢參數；列表與「選取目前篩選結果全部」用同一份
function listParams(page, pageSize) {
  const params = {
    page,
    page_size: pageSize,
    search: filterForm.search || undefined,
    protocol: filterForm.protocol || undefined,
    active: filterForm.active !== '' ? filterForm.active : undefined,
    // 標籤篩選（僅 admin/auditor；一般 user 帶參數伺服端 400）
    tags:
      (showsGlobalAssets.value || scopedViewer.value) && filterForm.tags.length
        ? filterForm.tags.join(',')
        : undefined,
    credential_pending:
      showsGlobalAssets.value && filterForm.credential_pending ? true : undefined,
  }

  // 節點過濾
  if (selectedNode.value === 'ungrouped') {
    params.ungrouped = true
  } else if (selectedNode.value) {
    params.node_id = selectedNode.value.id
    if (!includeSubtree.value) params.include_subtree = false
  }
  return params
}

// 取得資產列表
const fetchAssetList = async () => {
  if (!canViewAssets.value) return
  loading.value = true
  // 換頁、改篩選、重新整理都以新的一頁為準，選取不跨頁保留
  clearSelection()
  try {
    const response = await getAssetList(listParams(pagination.page, pagination.page_size))
    assetList.value = response.data
    applyListResponse(response)
    pagination.total = response.total
  } catch (error) {
    console.error('取得資產列表失敗:', error)
  } finally {
    loading.value = false
  }
}

// 處理過濾
const handleFilter = () => {
  pagination.page = 1
  void fetchAssetList()
}

// 重置過濾
const handleResetFilter = () => {
  filterForm.search = ''
  filterForm.protocol = ''
  filterForm.active = ''
  filterForm.tags = []
  filterForm.credential_pending = false
  pagination.page = 1
  void fetchAssetList()
}

// 處理分頁大小變更
const handleSizeChange = () => {
  void fetchAssetList()
}

// 處理頁碼變更
const handlePageChange = () => {
  void fetchAssetList()
}

// 權限標籤類型
const getPermissionTagType = (permission) => {
  const typeMap = {
    view: 'info',
    connect: 'success',
  }
  return typeMap[permission] || ''
}

// 權限文字（i18n：閉集走 locale key、未知值原樣顯示）
const getPermissionText = (permission) => {
  if (permission === 'view' || permission === 'connect') {
    return t(`assets.permission.${permission}`)
  }
  return permission
}

// 檢查是否可以連線：access_state（伺服端三態）優先，未標註時沿 permission 欄
const canConnect = (asset) => {
  // 停用資產一律不可連：前端擋入口、
  // 後端簽發點 403 asset_disabled 兜底；admin 同受（停用是資產態非權限態）
  if (asset.active === false) {
    return false
  }
  // 待配憑證先於角色短路：沒有掛載的資產誰都連不上
  if (asset.credential_pending) {
    return false
  }
  // 僅 Admin 保留角色短路（政策豁免帶審計、角色自動 connect 為真語義）；
  // auditor 執行期無角色自動 connect，落列表 permission 欄判定
  //（無顯式 grant 即禁用，不再顯示假入口）
  if (bypassesConnectGate.value) {
    return true
  }
  if (asset.access_state) {
    return asset.access_state === 'connectable'
  }
  return asset.permission === 'connect'
}

// 連線入口三態：需要申請／申請中——
// 停用資產一併封（申請/pending 入口不得引導向已停用資產）。
// 判準本體住 utils/asset-access.js：工作區側欄消費同一組狀態，
// 兩處各寫一份遲早會分歧
const needsRequest = (asset) =>
  needsAccessRequest(asset, { selfService: can('ui:self-service-actions') })

const isPendingRequest = (asset) =>
  isAccessPending(asset, { selfService: can('ui:self-service-actions') })

// 待配憑證（停用優先：停用資產沿停用成因呈現）
const isCredentialPending = (asset) => asset.active !== false && !!asset.credential_pending

// 能設定帳號憑證者（credential:create 或 credential:manage）可自己去「編輯 → 帳號」補；其他人只能請管理員處理
const credentialPendingTooltip = computed(() =>
  canSetCredential.value ? t('assets.credentialPendingTooltipAdmin') : t('assets.credentialPendingTooltip')
)

// 連線入口提示三態：停用 > 可連 > 無權限。
// 停用優先——canConnect 對停用資產無條件早退，若先判權限，admin 會看到
// 「權限不足」這種與事實不符的成因
const connectTooltipContent = (asset) => {
  if (asset.active === false) {
    return t('assets.disabledTooltip')
  }
  if (canConnect(asset)) {
    return t('assets.connectTooltip')
  }
  // 只有檢視權：說明這台既不能連線也不能申請（申請入口由伺服端狀態決定，這裡只補提示）
  return asset.permission === 'view' && !asset.access_state
    ? t('assets.viewOnlyTooltip')
    : t('assets.noPermTooltip')
}

// 重置表單
const resetForm = () => {
  dbRotationChannelBaseline.value = ''
  form.id = null
  form.name = ''
  form.protocol = 'ssh'
  form.host = ''
  form.port = 22
  form.credential_mode = canSetCredential.value ? 'dedicated' : 'shared'
  form.credential_id = null
  form.username = ''
  form.password = ''
  form.private_key = ''
  privateKeyError.value = ''
  form.description = ''
  form.tags = ''
  form.tagList = []
  form.node_ids = []
  form.access_policy = ''
  form.active = true
  form.db_name = ''
  form.db_tls_mode = ''
  form.db_ca_cert = ''
  form.allowed_databases = []
  form.rdp_security = ''
  form.rdp_verify_cert = false
  form.k8s_namespace = ''
  form.k8s_pod = ''
  form.k8s_container = ''
  form.sftp_enabled = false
  form.sftp_port = 22
  form.sftp_username = ''
  form.sftp_password = ''
  form.has_sftp_password = false
  resetRotationChannel('ssh')
  activeFormRef()?.clearValidate()
  activeAdvancedRef()?.clearServerError()
}

// 批次新增：完成後重整列表與標籤（匯入可能帶進新標籤）
const bulkVisible = ref(false)
const onBulkImported = () => {
  void fetchAssetList()
  void loadTagOptions()
}
// 完成畫面「查看未指定憑證的資產」：直接套上待配憑證篩選
const showCredentialPending = () => {
  filterForm.credential_pending = true
  handleFilter()
}

// 處理創建
const handleCreate = () => {
  resetForm()
  isEdit.value = false
  beginCreate()
  dialogVisible.value = true
}

// 掛載節點選項：平面列表組裝樹供表單 el-tree-select；
// 節點 CRUD 已收斂於左樹（AssetNodeTree），本頁僅消費
const nodeFlatList = ref([])

async function loadGroups() {
  if (!canViewAssets.value) return
  try {
    const res = await getAssetGroups()
    nodeFlatList.value = res.data || []
    applyPreviewRange()
  } catch (err) {
    console.error('載入節點失敗:', err)
  }
}

const baseNodeOptions = computed(() => {
  const byId = new Map()
  nodeFlatList.value.forEach((n) => {
    byId.set(n.id, { id: n.id, name: n.path || n.name, parent_id: n.parent_id, children: [] })
  })
  const roots = []
  byId.forEach((n) => {
    if (n.parent_id && byId.has(n.parent_id)) {
      byId.get(n.parent_id).children.push(n)
    } else {
      roots.push(n)
    }
  })
  return roots
})

// 範圍化檢視者：可選候選改取 getAssetGroups({ purpose }) 的 selectable 節點（見 useScopedAssetsPage）
const {
  scopedViewer,
  scopedEmpty,
  managementScope,
  applyListResponse,
  rowCan,
  rowDenial,
  scopedForm,
  scopedNodeOptions,
  nodesMissing,
  beginCreate,
  beginEdit,
  endScopedForm,
  submitNodeIds,
} = useScopedAssetsPage({
  t,
  fetchNodes: (params) => getAssetGroups(params),
  total: () => pagination.total,
  hasFilters: () =>
    !!(
      filterForm.search ||
      filterForm.protocol ||
      filterForm.active !== '' ||
      filterForm.tags.length ||
      filterForm.credential_pending ||
      selectedNode.value
    ),
})
const nodeSelectOptions = computed(() => scopedNodeOptions.value ?? baseNodeOptions.value)
// 頁首範圍行：只讀列表回應的 management_scope
const assetScopeLine = computed(() => lineFromManagementScope(managementScope.value))

// 範圍化檢視者要等第一份列表回來才知道自己是範圍化的：此時才取（投影後的）標籤字典
watch(scopedViewer, (on) => {
  if (on) void loadTagOptions()
})

// 直接開啟或重新整理頁面時，掛載早於能力載入：全域檢視能力到齊後補取字典
watch(showsGlobalAssets, (on) => {
  if (on) void loadTagOptions()
})

// 對話框與抽屜都關了就結束範圍化表單狀態，免得批次匯入沿用舊的選項
watch([dialogVisible, drawerVisible], ([a, b]) => {
  if (!a && !b) endScopedForm()
})

// 連線測試（走查補入口：API 既有但前端缺引用）
//
// 測試中態逐列獨立：原本是單一 testingId ＋
// 全頁禁用測試入口，一筆資產撥測就鎖住整頁。改為 id 集合後，先完成的那筆只從
// 集合移除自己，不會清掉他列的 spinner——原註解擔心的併發問題由集合語義解決。
const testingIds = ref(new Set())
const isTesting = (id) => testingIds.value.has(id)

async function handleTest(row) {
  // 同列 single-flight：該列撥測未結束前不得重複觸發
  if (testingIds.value.has(row.id)) {
    return
  }
  testingIds.value.add(row.id)
  try {
    const res = await testAssetConnection(row.id)
    const hostKeyMismatch = res.warning_code === 'RULE_SSH_HOST_KEY_CHANGED'
    if (res.success && hostKeyMismatch) {
      // 連線成功但主機身分與記錄不符：憑證已送到未核對的主機、已留痕告警。
      // 以不自動消失的通知卡明示；超管可由卡片直接開該資產的主機金鑰區塊
      notifyHostKeyMismatchTest({ assetId: row.id, latencyMs: res.latency_ms, onGo: openHostKeyEditor })
    } else if (res.success) {
      ElMessage.success(t('assets.testSuccess', { ms: res.latency_ms }))
    } else if (hostKeyMismatch) {
      // 不符放行後才失敗（例如目標拒絕認證）：失敗原因之外仍要保留不符與憑證可能已送出的警示
      ElMessage.warning(t('assets.testFailedHostKeyMismatch', {
        reason: resolveApiError({ code: res.code, error: res.message }, undefined, t('assets.unknownReason')),
      }))
    } else {
      // 收到回應：以該次撥測的失敗機器碼查譯（4.2）。三層降級同 resolveApiError：
      // code 譯文 → 後端 message → 未知原因
      ElMessage.warning(t('assets.testFailed', {
        reason: resolveApiError({ code: res.code, error: res.message }, undefined, t('assets.unknownReason')),
      }))
    }
    // await 到列表重載完成才解除測試中態：
    // 不 await 會在新資料到達前就收掉 spinner，短暫閃回上一次的可達性徽章。
    // 清除仍留在 finally——fetchAssetList 自身拋錯時中態才不會永久卡住
    await fetchAssetList()
  } catch (err) {
    console.error('連線測試失敗:', err)
    // 撥測請求本身失敗（4.2）：有回應就照回應的碼呈現；沒有回應（傳輸中斷或
    // 用戶端逾時）明示「撥測未完成」，不用通用「網路錯誤」把伺服端可服務的
    // 撥測失敗誤導成網路層問題
    if (err?.response) {
      ElMessage.error(t('assets.testFailed', {
        reason: resolveApiError(err.response.data, err.response.status, t('assets.unknownReason')),
      }))
    } else {
      ElMessage.error(t('assets.testIncomplete'))
    }
  } finally {
    testingIds.value.delete(row.id)
  }
}

// 可達徽章 tooltip：DB 協議的撥測只驗 TCP 埠可達（後端 probeTCP，不做握手與認證），
// 徽章必須就地說明，否則「可達」會被讀成「憑證已驗證」（4.4）
function connBadgeTooltip(row) {
  const base = row.last_test_status === 'reachable' && Number.isFinite(row.last_test_latency_ms)
    ? t('assets.testedAtWithLatency', { time: formatDateTime(row.last_test_at), ms: row.last_test_latency_ms })
    : t('assets.testedAt', { time: formatDateTime(row.last_test_at) })
  if (row.last_test_status === 'reachable' && isDatabaseProtocol(row.protocol)) {
    return `${base}｜${t('assets.portReachableOnly')}`
  }
  return base
}

// 主機帳號盤點入口：只限 SSH；持盤點權限點、全域資產檢視呈現點，或列旗標允許者才出現。
// 帶旗標的列旗標優先；非 POSIX 通道停用並就地說明
function inventoryEntryVisible(row) {
  if (!row || row.protocol !== 'ssh') return false
  return (
    can('account:discover') ||
    can('ui:assets-global') ||
    (hasActions(row) && actionAllowed(row, 'discover_accounts', false))
  )
}
function inventorySupported(row) {
  return effectiveRotationChannel(row) === 'posix_ssh'
}

// 盤點抽屜只收資產識別，開啟時自行 getAsset 取旗標與基本資料
const inventoryOpen = ref(false)
const inventoryAssetId = ref(0)
function openInventory(id) {
  inventoryAssetId.value = Number(id)
  inventoryOpen.value = true
}

// 深連結 ?inventory=<id>：讀參數、開抽屜、清參數（與 ?edit= 同作法）
function openInventoryFromQuery() {
  const id = Number(route?.query?.inventory)
  if (!id) return
  openInventory(id)
  const query = { ...route.query }
  delete query.inventory
  router?.replace({ query })
}

// 盤點抽屜的「前往」：關閉後開編輯抽屜，並捲到主機金鑰或帳號區
async function onInventoryGoto({ id, target }) {
  inventoryOpen.value = false
  // 專用帳號相關的下一步：開編輯抽屜並聚焦專用帳號區塊的「測試登入」（與深連結同一條落點流程）
  if (target === 'executor-test-login') {
    await openHostKeyEditor(Number(id), 'executor-test-login')
    return
  }
  try {
    const row = await getAsset(id)
    handleEdit(row)
    await nextTick()
    await nextTick()
    const sel = target === 'hostkey' ? '.host-key-item' : '[data-test="asset-account-rows"], .account-rows'
    document.querySelector(sel)?.scrollIntoView({ block: 'center' })
  } catch (err) {
    console.error('[Assets] 盤點前往編輯失敗:', err)
  }
}

// 盤點「納管」：關抽屜、開該資產的編輯抽屜、捲到帳號區並帶入預填（不自動送出）
const accountPrefill = ref(null)
async function onInventoryManage({ finding, asset }) {
  inventoryOpen.value = false
  const id = Number(asset?.id ?? finding?.asset_id)
  try {
    const row = await getAsset(id)
    handleEdit(row)
    accountPrefill.value = {
      assetId: id,
      username: finding.username,
      privileged: !!finding.privileged,
      fromInventory: true,
    }
    await scrollToAccounts()
  } catch (err) {
    console.error('[Assets] 盤點納管開啟編輯失敗:', err)
  }
}
async function scrollToAccounts() {
  await nextTick()
  await nextTick()
  document.querySelector('[data-test="asset-account-rows"], .account-rows')?.scrollIntoView({ block: 'center' })
}
// 納管成功條的「回到主機帳號盤點」：關編輯抽屜並重開盤點抽屜（抽屜重新讀取，已納管由後端計算）
function onBackToInventory() {
  const id = Number(form.id)
  drawerVisible.value = false
  accountPrefill.value = null
  if (id) openInventory(id)
}

// 列尾選單的專用帳號動作：打開選單時才讀那一列的狀態，按下開單台對話框
const { asset: hostMenuAsset, executor: hostMenuExecutor, status: hostMenuStatus, open: openHostMenu } = useRowHostMenu()
const hostTarget = ref(null)
const hostDialogsRef = ref(null)
const HOST_DIALOGS = { provision: 'openProvision', redeploy: 'openRedeploy', remove: 'openRemove', verify: 'openVerify' }
async function openHostDialog(action, row) {
  hostTarget.value = { asset: row, executor: hostMenuExecutor.value || { configured: false } }
  await nextTick()
  hostDialogsRef.value?.[HOST_DIALOGS[action]]?.()
}
function gotoHostJob(job) {
  router.push(`/executor-host-jobs/${job.id}`)
}

// 操作欄「更多」下拉分發（測試/刪除收納，降低欄寬與誤觸）
function handleRowCommand(command, row) {
  if (command.startsWith('host:')) {
    void openHostDialog(command.slice('host:'.length), row)
    return
  }
  if (command === 'inventory') {
    openInventory(row.id)
  } else if (command === 'test') {
    void handleTest(row)
  } else if (command === 'delete') {
    void handleDelete(row)
  }
}

// 開啟編輯當下的位址與傳輸欄位快照，供「儲存後會通知安全人員」提示比對
const securityBaseline = ref(null)
const securityChangeList = computed(() =>
  isEdit.value && drawerVisible.value ? securityChangeFields(securityBaseline.value, form) : []
)

// SSH 開關無法區分 WinRM、停用與依協議推導。比對回填後的表單，未改動就保留伺服端原值。
// CA 本體不回填，只有輸入新內容時才算改動。
const shouldSendRotationChannel = () => {
  if (!isEdit.value || form.winrm_ca_cert) return true
  const fields = ['protocol', 'rotation_channel', 'winrm_scheme', 'winrm_port', 'winrm_tls_mode', 'rotation_ssh_port']
  return fields.some((field) => form[field] !== securityBaseline.value[field])
}

// 開啟編輯當下的覆寫值，供降級確認比對（'' 表示跟隨全域）
const accessPolicyBaseline = ref('')

// 專用帳號區塊用「開啟抽屜當下的資產列」判斷協定與 Windows 族，不用編輯中的表單值
// openKey 每次開抽屜遞增：同一資產關閉再開時區塊據此重新讀取（抽屜關閉不卸載內容）
const executorAssetSnapshot = ref({ id: 0, name: '', host: '', protocol: '', windowsFamily: false, openKey: 0 })
let executorOpenSeq = 0

const handleEdit = (row) => {
  accountPrefill.value = null
  resetForm()
  executorAssetSnapshot.value = {
    id: row.id,
    name: row.name,
    host: row.host,
    protocol: row.protocol,
    windowsFamily: isWindowsFamily(row),
    openKey: ++executorOpenSeq,
  }
  isEdit.value = true
  beginEdit(row)
  form.id = row.id
  form.name = row.name
  form.protocol = row.protocol
  form.host = row.host
  form.port = row.port
  form.username = row.username
  form.description = row.description || ''
  form.tags = row.tags || ''
  form.tagList = row.tags ? row.tags.split(',').filter(Boolean) : []
  form.node_ids = [...(row.node_ids || [])]
  form.access_policy = row.access_policy || ''
  accessPolicyBaseline.value = form.access_policy
  form.active = row.active
  form.db_name = row.db_name || ''
  form.db_tls_mode = row.db_tls_mode || ''
  form.db_ca_cert = row.db_ca_cert || ''
  form.allowed_databases = [...(row.allowed_databases || [])]
  form.rdp_security = row.rdp_security || ''
  form.rdp_verify_cert = row.rdp_verify_cert || false
  form.k8s_namespace = row.k8s_namespace || ''
  form.k8s_pod = row.k8s_pod || ''
  form.k8s_container = row.k8s_container || ''
  form.sftp_enabled = row.sftp_enabled || false
  form.sftp_port = row.sftp_port || 22
  form.sftp_username = row.sftp_username || ''
  form.has_sftp_password = row.has_sftp_password || false
  // 改密通道回填：以有效通道收口（列表投影帶 effective_rotation_channel）；
  // CA 憑證本體不回顯，只以 has_winrm_ca_cert 決定「已設定，留空維持」的提示
  resetRotationChannel(row.protocol)
  const channel = effectiveRotationChannel(row)
  if (row.protocol === 'rdp') {
    form.rotation_channel = channel
  } else if (row.protocol === 'ssh') {
    form.rotation_channel = channel === 'windows_ssh' ? 'windows_ssh' : ''
  } else if (DB_ROTATION_PROTOCOLS.includes(row.protocol)) {
    form.rotation_channel = channel === 'db_native' ? 'db_native' : ''
  }
  dbRotationChannelBaseline.value = DB_ROTATION_PROTOCOLS.includes(row.protocol) ? form.rotation_channel : ''
  if (channel === 'windows_winrm') {
    form.winrm_scheme = row.winrm_scheme || 'http'
    form.winrm_port = row.winrm_port || WINRM_DEFAULT_PORTS[form.winrm_scheme]
    form.winrm_tls_mode = row.winrm_tls_mode || 'system'
    form.has_winrm_ca_cert = row.has_winrm_ca_cert || false
  }
  if (channel === 'windows_ssh' && row.protocol === 'rdp') {
    form.rotation_ssh_port = row.rotation_ssh_port || ROTATION_SSH_DEFAULT_PORT
  }
  // 注意：不填充密碼和私鑰（安全考量）；帳號與憑證在抽屜的帳號表內處理
  securityBaseline.value = pickSecurityBaseline(form)
  drawerVisible.value = true
}

// 處理提交
const handleSubmit = async () => {
  try {
    await activeFormRef()?.validate()

    // 協議改離查詢主控台支援的三種方言時，伺服端會清空允許清單。
    // 清單是管理者逐項填出來的，靜默清掉等於讓下一次改回協議時
    // 出現無從解釋的空樹——儲存前先把後果講明
    if (!isDBConsoleProtocol(form.protocol) && form.allowed_databases.length) {
      try {
        await confirmDestructive(
          t('assets.allowedDatabasesClearConfirm', { n: form.allowed_databases.length }),
          t('assets.allowedDatabasesClearTitle'),
          { confirmButtonText: t('assets.allowedDatabasesClearOk') }
        )
      } catch {
        return
      }
    }

    // 單台連線政策降級：編輯態且持存取政策權限點時，比較開啟當下的覆寫值與現在選的值；
    // 降級先確認，取消則不送出且顯示值回到原值。前端判斷只是提示，告警以後端為準
    const mayEditAccessPolicy = can(ACCESS_POLICY_PERM)
    if (isEdit.value && mayEditAccessPolicy) {
      const change = classifyOverrideChange(
        accessPolicyBaseline.value,
        form.access_policy,
        globalAccessPolicy.value
      )
      if (change.downgrade) {
        try {
          await confirmAccessPolicyDowngrade({ assetName: form.name, change })
        } catch {
          form.access_policy = accessPolicyBaseline.value
          return
        }
      }
    }

    submitting.value = true

    const data = {
      name: form.name,
      protocol: form.protocol,
      host: form.host,
      port: form.port,
      description: form.description,
      tags: form.tagList.join(','),
    }
    // 範圍化編輯沒動節點欄時不帶 node_ids（歸屬不變）；動過只送「已選且可選」者
    const nodePart = submitNodeIds(form.node_ids)
    if (nodePart.include) data.node_ids = nodePart.value
    // 無存取政策權限點：連線政策欄唯讀，新增與編輯的本文都不帶此鍵
    // 編輯態只在值相對開啟當下確實改變時才帶：未動就不送，免得存取政策範圍
    // 未涵蓋此資產的編輯者因為只改名稱而被伺服端判為不存在
    if (mayEditAccessPolicy && (!isEdit.value || form.access_policy !== accessPolicyBaseline.value)) {
      data.access_policy = form.access_policy
    }

    // 登入憑證來源二擇一：挑了共用憑證就只送識別，帳號名與秘密都在那一筆憑證上；
    // 兩種來源同時出現會被伺服端判為意圖不明而整筆拒絕。
    // 編輯態兩者都不送：帳號與憑證已在帳號表內各自存檔，再送開抽屜當下的舊帳號名
    // 會被伺服端拿去回寫預設帳號（換過共用憑證就整筆拒絕，帳號清空時還會補建）
    if (!isEdit.value) {
      if (form.credential_mode === 'shared') {
        data.credential_id = form.credential_id
      } else {
        data.username = form.username
      }
    }

    if (['mysql', 'postgres', 'redis', 'mssql'].includes(form.protocol)) {
      data.db_name = form.db_name
      data.db_tls_mode = form.db_tls_mode
      data.db_ca_cert = ['verify-ca', 'verify-full'].includes(form.db_tls_mode)
        ? form.db_ca_cert
        : ''
    }

    // 允許清單只對三種 SQL 方言送出；其餘協議連空陣列都不送，
    // 交由伺服端的清空規則處理殘值
    if (isDBConsoleProtocol(form.protocol)) {
      data.allowed_databases = [...form.allowed_databases]
    }

    // RDP 傳輸安全
    if (form.protocol === 'rdp') {
      data.rdp_security = form.rdp_security
      data.rdp_verify_cert = form.rdp_verify_cert
    }

    // rdp／ssh 新增或改動時整份送出（含清空用的空值）；資料庫協議只在涉及 db_native 時送通道欄
    if (form.protocol === 'rdp' || form.protocol === 'ssh') {
      if (shouldSendRotationChannel()) Object.assign(data, buildRotationChannelPayload())
    } else if (DB_ROTATION_PROTOCOLS.includes(form.protocol)) {
      Object.assign(data, buildDBRotationChannelPayload())
    }

    if (form.protocol === 'k8s') {
      data.k8s_namespace = form.k8s_namespace
      data.k8s_pod = form.k8s_pod
      data.k8s_container = form.k8s_container
      data.k8s_ca_cert = form.k8s_ca_cert
      data.k8s_insecure_skip_tls = form.k8s_insecure_skip_tls
    }

    // VNC SFTP 側車（vnc-file-transfer）：密碼留空＝後端沿用既有
    if (form.protocol === 'vnc') {
      data.sftp_enabled = form.sftp_enabled
      if (form.sftp_enabled) {
        data.sftp_port = form.sftp_port
        data.sftp_username = form.sftp_username
        if (form.sftp_password) {
          data.sftp_password = form.sftp_password
        }
      }
    }

    // 秘密只在「這台專用」時隨新增資產送出；編輯態的憑證一律走帳號表，
    // 不從資產表單改（共用憑證的秘密改動會影響其他台，那件事屬於憑證庫）
    if (!isEdit.value && form.credential_mode === 'dedicated') {
      if (form.password) {
        data.password = form.password
      }
      if (form.private_key) {
        data.private_key = form.private_key
      }
    }
    if (isEdit.value) {
      data.active = form.active
    }

    if (isEdit.value) {
      await updateAsset(form.id, data)
      ElMessage.success(t('assets.updated'))
    } else {
      // 私鑰欄的錯誤改掛在欄位下方，不另出頁頂提示
      await createAsset(data, { skipErrorToast: isPrivateKeyFieldError })
      // 未掛任何節點的資產落在「未分組」，提示去向（走查實證：不提示會以為資產消失）
      ElMessage.success(nodePart.include && nodePart.value.length ? t('assets.created') : t('assets.createdUngrouped'))
    }

    dialogVisible.value = false
    drawerVisible.value = false
    void fetchAssetList()
    nodeTreeRef.value?.reloadTree()
    // 儲存可能引入新標籤：刷新清單供下拉/治理即時取用
    void loadTagOptions()
  } catch (error) {
    if (error?.errors) {
      // 驗證錯誤，不需要處理
      return
    }
    if (isPrivateKeyFieldError(error)) {
      const { data, status } = error.response
      privateKeyError.value = looksLikePublicKey(form.private_key)
        ? t('assets.credentialSection.privateKeyLooksPublic')
        : resolveApiError(data, status)
      return
    }
    // 伺服端把錯誤指到收合起來的欄位時要展開：紅字掛在看不見的欄位上，
    // 使用者只會看到一個沒有理由的失敗
    if (isAdvancedFieldError(error)) {
      activeAdvancedRef()?.markServerError()
    }
    console.error('提交失敗:', error)
  } finally {
    submitting.value = false
  }
}

// 基本資料四欄以外的驗證錯誤都當作收合區的事：欄位名對得上就照它，
// 對不上時寧可展開（多展開一次的代價，遠小於讓人對著看不見的欄位重試）
// 登入憑證區的欄位不在收合區內，錯誤直接掛在該欄
const BASIC_FIELDS = ['name', 'protocol', 'host', 'port']
const CREDENTIAL_FIELDS = ['private_key']

// field 可在 params（訊息模板的插值）或回應頂層（純欄位指向）
function errorField(error) {
  const data = error?.response?.data
  return data?.params?.field ?? data?.field
}

function isAdvancedFieldError(error) {
  const status = error?.response?.status
  if (status !== 400 && status !== 409 && status !== 422) return false
  const field = errorField(error)
  return !field || (!BASIC_FIELDS.includes(field) && !CREDENTIAL_FIELDS.includes(field))
}

function isPrivateKeyFieldError(error) {
  return error?.response?.status === 400 && errorField(error) === 'private_key'
}

// 貼成公鑰是最常見的誤貼：單行、以金鑰型別名開頭。只用來挑一句更貼切的說明，
// 私鑰能不能用仍由伺服端判定
const PUBLIC_KEY_RE = /^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) \S+/

function looksLikePublicKey(value) {
  const text = (value || '').trim()
  return !text.includes('\n') && PUBLIC_KEY_RE.test(text)
}

// 處理刪除
const handleDelete = async (row) => {
  try {
    await ElMessageBox.confirm(
      t('assets.deleteConfirm', { name: row.name }),
      t('common.deleteConfirmTitle'),
      {
        confirmButtonText: t('common.deleteConfirmButton'),
        cancelButtonText: t('common.cancel'),
        type: 'warning',
      }
    )
  } catch {
    return // 使用者取消
  }

  try {
    await deleteAsset(row.id)
    ElMessage.success(t('assets.deleted'))
    void fetchAssetList()
    nodeTreeRef.value?.reloadTree()
  } catch (error) {
    console.error('刪除失敗:', error)
  }
}

// 處理連線
const handleConnect = (row) => {
  // 工作區入口（session-workspace）：新分頁開工作區並自動開啟該資產頁籤
  window.open(`/workspace?asset=${row.id}`, '_blank')
}

// 申請連線對話框
const lastCreatedRequest = ref(null)
const applyError = ref('')
const applyVisible = ref(false)
const applying = ref(false)
const applyTarget = ref(null)
const applyFormRef = ref(null)
const applyForm = reactive({ reason: '', duration_minutes: 60, date_start: null })

// 理由必填且不可全空白（審核人與稽核紀錄都會看到）
const applyFormRules = computed(() => ({
  reason: [
    {
      required: true,
      validator: (rule, value, callback) => {
        if (!value || !value.trim()) {
          callback(new Error(t('assets.applyReasonRequired')))
        } else {
          callback()
        }
      },
      trigger: 'blur',
    },
  ],
}))

const applyHint = computed(() => {
  if (!applyTarget.value) return ''
  if (applyTarget.value.access_state === 'reason_required') {
    return t('assets.applyHintReason', { name: applyTarget.value.name })
  }
  return t('assets.applyHintApproval', { name: applyTarget.value.name })
})

const openApplyDialog = (row) => {
  applyTarget.value = row
  applyError.value = ''
  applyForm.reason = ''
  applyForm.duration_minutes = 60
  applyForm.date_start = null
  applyVisible.value = true
}

const submitApply = async () => {
  if (!applyTarget.value) return
  try {
    await applyFormRef.value.validate()
  } catch {
    return // 驗證未過，紅字就近提示
  }
  applying.value = true
  applyError.value = ''
  try {
    const payload = {
      asset_id: applyTarget.value.id,
      reason: applyForm.reason.trim(),
      duration_minutes: applyForm.duration_minutes,
    }
    if (applyForm.date_start) {
      payload.date_start = new Date(applyForm.date_start).toISOString()
    }
    const created = await createAccessRequest(payload)
    lastCreatedRequest.value = created
    applyVisible.value = false
    if (created.status === 'approved') {
      // 填理由段：自動核准，直接開工作區連線（重跑標準連線流程）
      const granted = (created.items?.[0]?.accounts || []).filter((a) => a && a !== '@ALL')
      ElMessage.success(
        granted.length
          ? t('assets.applyApprovedWithAccounts', { accounts: granted.join(', ') })
          : t('assets.applyApproved'),
      )
      window.open(`/workspace?asset=${applyTarget.value.id}`, '_blank')
    } else {
      ElMessage.success(t('assets.applySubmitted'))
    }
  } catch (error) {
    const data = error?.response?.data
    // 申請人在送出前已失去連線權（頁面沒重新整理）：就近在對話框內說明
    if (data?.code === 'RULE_ACCESS_REQUEST_CONNECT_REQUIRED') applyError.value = resolveApiError(data, error.response.status)
    if (data?.code === 'VALIDATION_ACCOUNT_NOT_ON_ASSET' && data.details?.item_index === 0 && data.details?.asset_id === applyTarget.value.id) applyError.value = resolveApiError(data, error.response.status)
    // Existing request inputs remain intact on failure.
    console.error('送出申請失敗:', error)
  } finally {
    applying.value = false
    void fetchAssetList()
  }
}

// 緊急連線：對話框內次入口觸發，強制事由，
// 成功即開工作區。開關/資格由伺服端裁決，403 由攔截器顯示白話訊息
const breakGlassVisible = ref(false)
const breakGlassing = ref(false)
const breakGlassTarget = ref(null)
const breakGlassReason = ref('')

const openBreakGlassDialog = (row) => {
  breakGlassTarget.value = row
  breakGlassReason.value = ''
  breakGlassVisible.value = true
}

const submitBreakGlass = async () => {
  if (!breakGlassTarget.value || !breakGlassReason.value.trim()) return
  breakGlassing.value = true
  try {
    await breakGlassConnect({
      asset_id: breakGlassTarget.value.id,
      reason: breakGlassReason.value.trim(),
    })
    const assetId = breakGlassTarget.value.id
    breakGlassVisible.value = false
    applyVisible.value = false
    ElMessage.success(t('assets.breakGlassStarted'))
    window.open(`/workspace?asset=${assetId}`, '_blank')
  } catch (error) {
    // 403 未開放/無資格、409 重複破窗等由攔截器顯示後端訊息
    console.error('緊急連線失敗:', error)
  } finally {
    breakGlassing.value = false
    void fetchAssetList()
  }
}

// 申請中：說明現況＋導向我的申請（按鈕不鎖死——狀態過時時後端閘會自癒）
const showPendingInfo = async (row) => {
  const key = row.pending_request_id ? 'assets.pendingInfoWithId' : 'assets.pendingInfo'
  try {
    await ElMessageBox.confirm(
      t(key, { name: row.name, id: row.pending_request_id }),
      t('assets.pendingInfoTitle'),
      {
        confirmButtonText: t('assets.viewMyRequests'),
        cancelButtonText: t('connect.ok'),
        type: 'info',
      }
    )
    window.location.href = '/my-requests'
  } catch {
    // 知道了：僅關閉
  }
}

// 資產連線政策的繼承文案：表單開啟時查一次
// 全域預設，「跟隨全域設定（目前：X）」動態回顯；查失敗降級為無值文案
//（admin-only 端點，開編輯表單者必為 admin）
const globalAccessPolicy = ref('')
const loadGlobalAccessPolicy = async () => {
  try {
    const res = await getSecurityPolicies()
    const policy = (res.data || []).find((p) => p.key === 'access_policy_default')
    globalAccessPolicy.value = policy ? policy.value : ''
  } catch (error) {
    console.error('載入全域存取政策失敗:', error)
    globalAccessPolicy.value = ''
  }
}
watch([dialogVisible, drawerVisible], ([dialogOpen, drawerOpen]) => {
  if (dialogOpen || drawerOpen) void loadGlobalAccessPolicy()
})

const inheritPolicyLabel = computed(() => {
  const current = accessPolicyEnumLabels[globalAccessPolicy.value]
  return current
    ? t('assets.inheritPolicyWithCurrent', { value: current })
    : t('assets.inheritPolicy')
})

// 掛載時取得資料
onMounted(() => {
  void fetchAssetList()
  // 分組選項與分組管理對話框共用：掛載即載入（原本只在增刪組後載入，
  // 新 session 開頁分組下拉恆空、對話框誤顯「尚無分組」）
  void loadGroups()
  // 標籤清單（篩選下拉/表單自動完成/治理共用；僅 admin/auditor 端點可達）
  void loadTagOptions()
  // 欄位偏好：角色解析之後載入（key 角色分域）
  loadColumnPrefs()
  void openEditFromQuery()
  void openApplyFromQuery()
  openInventoryFromQuery()
})

// 資產編輯深連結：?edit=<id> 直開編輯框並捲至
// 主機金鑰欄位（終端 host key 拒線引導的落點）。404（不存在或不可視）由攔截器
// 統一 toast「資產不存在」，此處只清參數——不洩漏存在性
async function openEditFromQuery() {
  // route/router 缺席防禦（單測掛載無 router 注入）：無 query 即無深連結，直接略過
  const id = Number(route?.query?.edit)
  if (!id) return
  const focusKey = typeof route?.query?.focus === 'string' ? route.query.focus : ''
  let cleared = false
  const clearParams = () => {
    if (cleared) return
    cleared = true
    const query = { ...route.query }
    delete query.edit
    delete query.focus
    router?.replace({ query })
  }
  try {
    // 全域盤點頁「納管」帶來的一次性預填：取出即清空，資產不符就丟棄；
    // 抽屜開啟後立即清參數，不等聚焦目標出現（等待期間重新整理不會重複觸發）
    await openHostKeyEditor(id, focusKey, clearParams, takeManagePrefill(id))
  } finally {
    clearParams()
  }
}

// 開資產編輯框並依落點表捲動：深連結與連線測試通知卡的「前往資產設定」共用。
// 未帶或查無 focus 時沿用主機金鑰（非 SSH 資產本來就沒有該區塊，逾時後不捲）
async function openHostKeyEditor(id, focusKey = '', onOpened = () => {}, prefill = null) {
  try {
    const asset = await getAsset(id)
    handleEdit(asset)
    if (prefill) {
      accountPrefill.value = { ...prefill, fromInventory: true }
      onOpened()
      await scrollToAccounts()
      return
    }
    // 抽屜的內容在開啟動畫之後才進 DOM，故多等一拍再捲
    await nextTick()
    await nextTick()
    onOpened()
    // 主機金鑰區塊在渲染當下就存在（或根本沒有），不等待；其他落點最多等 2 秒
    const waits = focusKey && focusKey !== 'host-key' && EDIT_FOCUS_TARGETS[focusKey]
    await applyEditFocus({
      targets: EDIT_FOCUS_TARGETS,
      key: focusKey,
      isOpen: () => drawerVisible.value,
      scrollTimeout: waits ? 2000 : 0,
    })
  } catch (err) {
    console.error('[Assets] 編輯深連結載入失敗:', err)
  }
}

// 申請深連結：?apply=<id> 由工作區「前往資產頁申請」帶來。只在該資產仍需申請時
// 自動開申請表單；審核中或已可連時改提示目前狀態。404（不存在或不可視）沿用
// 攔截器的統一呈現、不洩漏存在性。無論結果都清掉參數，重新整理不再觸發
async function openApplyFromQuery() {
  const raw = route?.query?.apply
  if (raw === undefined) return
  const id = Number(raw)
  try {
    if (!Number.isInteger(id) || id <= 0) return
    const detail = await getAsset(id)
    const row = await findListedRow(detail)
    if (needsRequest(row)) {
      openApplyDialog(row)
    } else if (isPendingRequest(row)) {
      ElMessage.info(t('assets.applyLinkPending', { name: row.name }))
    } else if (row.access_state === 'connectable') {
      ElMessage.info(t('assets.applyLinkConnectable', { name: row.name }))
    } else if (row.permission === 'view' && !row.access_state) {
      ElMessage.warning(t('assets.applyLinkViewOnly', { name: row.name }))
    } else {
      ElMessage.info(t('assets.applyLinkUnavailable', { name: row.name }))
    }
  } catch (err) {
    console.error('[Assets] 申請深連結載入失敗:', err)
  } finally {
    const query = { ...route.query }
    delete query.apply
    router?.replace({ query })
  }
}

// 資產詳情端點不帶存取狀態標註（那是列表回應的欄位），故以名稱查列表取同一
// 資產的已標註列；查不到（例如列表另有篩選）時退用詳情，交由狀態判準回退
async function findListedRow(detail) {
  try {
    const resp = await getAssetList({ search: detail.name, page: 1, page_size: 100 })
    const listed = (resp?.data || []).find((a) => a.id === detail.id)
    return listed ? { ...detail, ...listed } : detail
  } catch {
    return detail
  }
}
</script>

<style scoped>
.action-reason { display: block; font-size: var(--ot-font-size-xs); color: var(--ot-text-secondary); line-height: 1.4; white-space: normal; max-width: 260px; }
.created-request { border: 1px solid var(--ot-border-subtle); border-radius: var(--ot-radius-md); padding: var(--ot-space-md); margin: var(--ot-space-md) 0; }
.created-request a { color: var(--ot-primary); }
.assets {
  /* MainLayout already provides padding via --ot-space-lg */
}

.asset-name {
  color: var(--ot-text-primary);
}

.muted-dash {
  color: var(--ot-text-disabled);
}

.asset-desc {
  color: var(--ot-text-secondary);
  font-size: 12px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
}


.filter-bar {
  margin-bottom: var(--ot-space-md);
  padding: var(--ot-space-md);
  background: var(--ot-bg-surface);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-lg);
}

.tree-column {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
  flex-shrink: 0;
}

.preview-range-bar {
  /* width:0 + min-width:100%：寬度跟著節點樹欄，不反過來撐開節點樹欄壓到分隔線 */
  box-sizing: border-box;
  width: 0;
  min-width: 100%;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--ot-space-xs);
  padding: var(--ot-space-xs) var(--ot-space-sm);
  background-color: var(--ot-primary-dim);
  border-radius: var(--ot-radius-lg);
  font-size: var(--ot-font-size-sm);
}

.preview-range-bar :deep(.el-select) {
  flex: 1 1 120px;
  min-width: 0;
}

.preview-range-label {
  font-weight: 600;
}

.preview-range-note,
.preview-range-options-note,
.preview-total-note {
  color: var(--ot-text-secondary);
  font-size: var(--ot-font-size-sm);
}

.preview-total-note {
  margin: var(--ot-space-xs) 0 0;
}

.tree-table-layout {
  display: flex;
  gap: var(--ot-space-md);
  align-items: flex-start;
}

.host-batch-hint {
  margin: 0 0 var(--ot-space-sm);
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  text-align: right;
}

.node-filter-bar {
  display: flex;
  align-items: center;
  gap: var(--ot-space-md);
  padding: 6px 0;
  margin-bottom: var(--ot-space-xs);
  color: var(--ot-text-secondary);
  font-size: 13px;
}

.node-paths-empty {
  color: var(--ot-text-secondary);
}

.list-panel {
  flex: 1;
  min-width: 0;
}

.list-panel-legacy {
  background: var(--ot-bg-surface);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-lg);
  padding: var(--ot-space-md);
  min-height: 400px;
}

.pagination {
  margin-top: var(--ot-space-md);
  display: flex;
  justify-content: flex-end;
}


/* 抽屜標題列：資產名與連線位址並列，關掉抽屜前都看得到自己在改哪一台 */
.drawer-title {
  display: flex;
  align-items: baseline;
  gap: var(--ot-space-sm);
}

.drawer-title h2 {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}

.drawer-subtitle {
  font-family: var(--ot-font-mono, monospace);
  font-size: 12px;
  color: var(--el-text-color-secondary);
}

.apply-hint {
  margin-bottom: var(--ot-space-md);
}


.break-glass-entry {
  text-align: center;
}

.break-glass-note {
  margin: 8px 0 0;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  line-height: 1.5;
}

.manage-groups-btn {
  margin-left: 8px;
}

.tag-chip {
  margin-right: 4px;
}

/* 協議欄專用緊縮 padding：el-table .cell 預設 12px×2 吃掉 24px，
   POSTGRES chip（實測 84.2px）在 width 100 下需內容區 ≥88px */
.list-panel :deep(.protocol-col .cell) {
  padding-left: 6px;
  padding-right: 6px;
}

/* 狀態欄縱排：啟用 tag＋連測徽章 */
.status-tags {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-xs);
}

.pending-tag {
  margin-left: var(--ot-space-xs);
}

.status-stack {
  display: flex;
  flex-direction: column;
  gap: 2px;
  align-items: flex-start;
}

.conn-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}

.conn-badge .conn-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
}

.conn-badge.ok {
  color: var(--el-color-success);
}

.conn-badge.ok .conn-dot {
  background: var(--el-color-success);
}

.conn-badge.fail {
  color: var(--el-color-danger);
}

.conn-badge.fail .conn-dot {
  background: var(--el-color-danger);
}

.conn-badge.testing {
  color: var(--el-color-primary);
}

.conn-badge.muted {
  color: var(--el-text-color-placeholder);
}

/* 主機欄：截斷＋行內傳輸風險常駐標記 */
.host-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
}

.host-text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.host-risk {
  flex-shrink: 0;
  font-size: 12px;
  color: var(--el-color-warning);
  border: 1px solid var(--el-color-warning);
  border-radius: 3px;
  padding: 0 4px;
  line-height: 18px;
  cursor: help;
}

/* 節點欄截斷（tooltip 恆掛） */
.node-paths {
  display: inline-block;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  vertical-align: bottom;
}

/* 自選加欄溢寬時卷軸常顯：作用域限資產列表，不 hover 才現形 */
.list-panel :deep(.el-scrollbar__bar.is-horizontal) {
  opacity: 1;
}

.column-settings-item {
  margin-right: 0;
}

.tag-filter-select {
  min-width: 180px;
}



</style>

<style>
/* 下拉選單 teleport 至 body，scoped 樣式打不到，須全域 */
.el-dropdown-menu__item.dropdown-danger {
  color: var(--el-color-danger);
}
</style>

<style>
/* 預覽範圍下拉：寬度跟著選擇器、不超出視窗；長路徑以省略號收尾 */
.preview-range-popper {
  max-width: calc(100vw - 16px);
}
.preview-range-popper .el-select-dropdown__item {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
