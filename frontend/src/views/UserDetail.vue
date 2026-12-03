<template>
  <div
    class="user-detail"
    data-test="user-detail"
  >
    <el-alert
      v-if="loadFailed"
      type="error"
      :closable="false"
      show-icon
      :title="$t('userDetail.loadFailed')"
      data-test="user-load-failed"
    />
    <template v-else-if="user">
      <PageHeader :title="user.username">
        <template #actions>
          <PermissionOverviewUserSwitch
            v-if="tab === 'permissions'"
            @switch="switchUser"
          />
          <el-tag
            v-if="holder === 'super'"
            type="danger"
            data-test="protected-super"
          >
            {{ $t('userDetail.header.protectedSuper') }}
          </el-tag>
          <el-tag
            v-else-if="holder === 'security'"
            type="warning"
            data-test="protected-security"
          >
            {{ $t('userDetail.header.protectedSecurity') }}
          </el-tag>
        </template>
      </PageHeader>
      <el-alert
        v-if="holder"
        :type="holder === 'super' ? 'error' : 'warning'"
        :closable="false"
        show-icon
        :title="holder === 'super' ? $t('userDetail.banner.super') : $t('userDetail.banner.security')"
        data-test="protected-banner"
      />
      <!-- 可以管理其他使用者、只有 passkey 沒有驗證器 App（H-8）：網址改變時他會登不進來 -->
      <el-alert
        v-if="user.totp_required_missing === true"
        type="warning"
        :closable="false"
        show-icon
        :title="$t('passkey.admin.detailTitle')"
        :description="$t('passkey.admin.detailBody', { user: user.username })"
        data-test="totp-required-missing-banner"
      />
      <el-tabs
        :model-value="tab"
        @update:model-value="changeTab"
      >
        <el-tab-pane
          :label="$t('userDetail.tabs.basic')"
          name="basic"
        >
          <UserAccountForm
            inline
            :user="user"
            @saved="load"
          />
          <UserSecondFactorSummary
            v-if="user.kind !== 'agent'"
            :user="user"
          />
          <UserAccountActions
            layout="panel"
            :row="user"
            :account-ops="accountOps"
            @open-password="openPassword"
            @open-identities="openIdentities"
            @changed="onTokensMayChange"
            @deleted="goList"
          />
        </el-tab-pane>
        <el-tab-pane
          :label="$t('userDetail.tabs.roles')"
          name="roles"
          lazy
        >
          <UserRoleScopeTab
            :user-id="user.id"
            :username="user.username"
            :role-sets="roleSets"
            :snapshot="snapshot"
            :approver-only="user.approver_only === true"
            @changed="onTokensMayChange"
            @view-api-tokens="changeTab('apiTokens')"
          />
        </el-tab-pane>
        <el-tab-pane
          :label="$t('userDetail.tabs.permissions')"
          name="permissions"
          lazy
        >
          <UserPermissionOverviewTab
            :user-id="user.id"
            @view-api-tokens="changeTab('apiTokens')"
          />
        </el-tab-pane>
        <el-tab-pane
          v-if="showApiTokens"
          :label="$t('userDetail.tabs.apiTokens')"
          name="apiTokens"
          lazy
        >
          <UserApiTokensTab
            ref="apiTokensTabRef"
            :user-id="user.id"
            :username="user.username"
            :holder="holder"
          />
        </el-tab-pane>
      </el-tabs>
      <UserAccountDialogs
        ref="dialogsRef"
        :refresh-user="refreshUser"
      />
    </template>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import { getUserDetail } from '@/api/user'
import { apiErrorSummary } from '@/api/redact'
import { clearDetailSubject, setDetailSubject } from '@/utils/detailTitle'
import UserAccountForm from './users/components/UserAccountForm.vue'
import UserAccountActions from './users/components/UserAccountActions.vue'
import UserSecondFactorSummary from './users/components/UserSecondFactorSummary.vue'
import UserAccountDialogs from './users/components/UserAccountDialogs.vue'
import UserRoleScopeTab from './users/components/UserRoleScopeTab.vue'
import UserPermissionOverviewTab from './users/components/UserPermissionOverviewTab.vue'
import PermissionOverviewUserSwitch from './users/components/PermissionOverviewUserSwitch.vue'
import UserApiTokensTab from './users/components/UserApiTokensTab.vue'
import { protectedIdentity } from './users/accountActionStates'

/**
 * 使用者詳情頁：基本資料（共用列表頁的編輯表單與帳號動作，另疊加伺服器下發的保護分類）、
 * 角色與範圍、權限一覽、API token 四個分頁（AI agent 沒有 API token 分頁）。進入資格與使用者列表相同，由路由的入口規則把關。
 */
const route = useRoute()
const router = useRouter()

const user = ref(null)
const roleSets = ref({ manual: [], mapped: [] })
const snapshot = ref(null)
const accountOps = ref(null)
const loadFailed = ref(false)
const dialogsRef = ref(null)

const userId = computed(() => Number(route.params.id))
// AI agent 用自己的鑰匙，不建立 API token
const showApiTokens = computed(() => user.value?.kind !== 'agent')
const tabs = computed(() => (showApiTokens.value ? ['basic', 'roles', 'permissions', 'apiTokens'] : ['basic', 'roles', 'permissions']))
const tab = computed(() => (tabs.value.includes(route.query.tab) ? route.query.tab : 'basic'))
const holder = computed(() => protectedIdentity(accountOps.value))

const parseSnapshotGroups = (raw) => {
  if (!raw) return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.map((v) => String(v)) : [String(raw)]
  } catch {
    return [String(raw)]
  }
}

const apply = (res) => {
  const data = res?.data || {}
  user.value = data
  setDetailSubject(data.username)
  roleSets.value = res?.role_sets || { manual: [], mapped: [] }
  accountOps.value = res?.account_ops || null
  snapshot.value = data.group_snapshot_at
    ? {
        channel: data.group_snapshot_channel || '',
        groups: parseSnapshotGroups(data.group_snapshot_groups),
        at: data.group_snapshot_at,
      }
    : null
}

const load = async () => {
  try {
    apply(await getUserDetail(userId.value))
    loadFailed.value = false
    return true
  } catch (error) {
    console.error(...apiErrorSummary('user_detail_failed', error))
    if (!user.value) loadFailed.value = true
    return false
  }
}

// 角色或帳號狀態變了，API token 的狀態（暫停、恢復、已收回的角色）跟著變：
// 分頁先前開過就已掛載且保有舊資料，這裡一併重讀，切回去看到的才是儲存後的樣子
const apiTokensTabRef = ref(null)
const onTokensMayChange = () => {
  void load()
  void apiTokensTabRef.value?.load()
}

const refreshUser = async (id) => {
  const ok = await load()
  return { ok, user: ok && user.value?.id === id ? { ...user.value } : null }
}

const changeTab = (name) => {
  router?.replace({ query: { ...route.query, tab: name } })
}
// 權限一覽右上的使用者切換：換成新使用者的網址，仍停在權限一覽
const switchUser = (id) => {
  if (!id || id === user.value?.id) return
  router?.push({ path: `/users/${id}`, query: { tab: 'permissions' } })
}
const openPassword = (row) => dialogsRef.value?.openPassword(row)
const openIdentities = (row) => dialogsRef.value?.openIdentities(row)
const goList = () => router?.push('/users')

watch(userId, () => {
  user.value = null
  void load()
})
onMounted(load)
onBeforeUnmount(clearDetailSubject)
</script>

<style scoped>
.user-detail {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}
</style>
