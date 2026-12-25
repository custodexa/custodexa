// 建立專用帳號的表單：預設值、能不能往下走，以及換成請求用的形狀。單台與批次共用。
import { t } from '@/i18n'
import { can } from '@/composables/useCapabilities'
import { DEFAULT_ACCOUNT_NAME, isValidAccountName } from '@/constants/executorHostJobs'

// 來源位址清單所在的頁面
export const POLICY_LINK = '/security-policies'

export function defaultProvisionForm() {
  return {
    keySource: can('credential:create') ? 'generate' : 'shared',
    accountName: DEFAULT_ACCOUNT_NAME,
    sharedCredential: null,
    sharedCredentialId: null,
    ownership: null,
    ownerStatus: 'loading',
    ownerPath: '',
    restrict: false,
    runInventory: true,
  }
}

const OWNER_REASON = { loading: 'loading', failed: 'loadFailed', none: 'none', unpicked: 'required' }

/** 還不能送出或進下一步的原因；帳號名稱不合規由欄位自己說明，這裡只回 blocked */
export function provisionBlocker(form) {
  const blocked = (reason = '') => ({ blocked: true, reason })
  if (form.keySource === 'shared' && !form.sharedCredentialId) return blocked(t('executorHost.wizard.pickKey'))
  if (form.keySource === 'generate_shared' && (form.ownerStatus !== 'ready' || !form.ownership)) {
    return blocked(t(`executorHost.owner.${OWNER_REASON[form.ownerStatus] || 'loading'}`))
  }
  if (form.keySource !== 'shared' && !isValidAccountName(form.accountName)) return blocked()
  return { blocked: false, reason: '' }
}

/** 表單換成 buildHostJobBody 的輸入 */
export const provisionRequest = (form) => ({
  action: 'provision',
  keySource: form.keySource,
  sharedCredentialId: form.sharedCredentialId,
  accountName: form.accountName,
  ownership: form.ownership,
  sourceMode: form.restrict ? 'apply' : 'none',
  runInventory: form.runInventory,
})

export const accountOf = (form) =>
  (form.keySource === 'shared' ? form.sharedCredential?.username || '' : form.accountName)
