<!--
  HostSingleDialogs：單台主機動作的對話框與送出。區塊只呼叫 openProvision、openRedeploy、openRemove、
  openVerify、retry、takeOver，送出成功時收到 submitted(job)；移除另帶動作之前的金鑰來源。
  重試沿用已登錄的帳號與金鑰，台數不會增加，直接送。
  接管會把共用金鑰放到這一台，一律先確認總台數。
-->
<template>
  <HostProvisionDialog
    v-model="provisionOpen"
    :asset-id="assetId"
    :host="host"
    :prefill="prefill"
    @submitted="(job) => emit('submitted', job)"
    @state-changed="emit('state-changed')"
  />
  <HostRedeployDialog
    v-model="redeployOpen"
    :asset-id="assetId"
    :host="host"
    :account="executor.username || ''"
    :deployment="executor.deployment || null"
    :readopt="readopt"
    @submitted="(job) => emit('submitted', job)"
    @state-changed="emit('state-changed')"
  />
  <HostRemoveDialog
    v-model="removeOpen"
    :asset-id="assetId"
    :host="host"
    @submitted="(job, before) => emit('submitted', job, before)"
    @state-changed="emit('state-changed')"
  />
  <HostVerifyDialog
    v-model="verifyOpen"
    :asset-id="assetId"
    :account="executor.username || ''"
    @submitted="(job) => emit('submitted', job)"
    @state-changed="emit('state-changed')"
  />
  <HostAdoptConfirm
    :model-value="!!pending"
    :account="pending?.account || ''"
    :submitting="submitting"
    :blocked="!canRun || (needsTotal && !totalReady)"
    :checking="checking"
    :error="shownError"
    @update:model-value="closePending"
    @confirm="send"
    @recheck="checkPending"
  >
    <p
      v-if="firstContact"
      data-test="adopt-first-contact"
    >
      {{ firstContact }}
    </p>
    <SharedTotalConfirm
      v-if="total !== null"
      v-model="ack"
      scope="one"
      :total="total"
      :changed-from="changed ? changed.from : null"
      :disabled="submitting"
    />
  </HostAdoptConfirm>
</template>

<script setup>
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { listAssetAccounts } from '@/api/assetAccounts'
import { getHostJob } from '@/api/executorHostJobs'
import { useHostJobPrecheck } from '@/composables/useHostJobPrecheck'
import { useHostJobSubmit } from '@/composables/useHostJobSubmit'
import { buildHostJobBody, needsTotalConfirm } from '@/utils/executorHostRequest'
import { provisionPrefill, retryRequest, takeOverRequest } from '@/utils/executorHostSingle'
import { joinSentences } from '@/utils/executorHostText'
import HostAdoptConfirm from '@/components/executor-host/HostAdoptConfirm.vue'
import HostProvisionDialog from '@/components/executor-host/HostProvisionDialog.vue'
import HostRedeployDialog from '@/components/executor-host/HostRedeployDialog.vue'
import HostRemoveDialog from '@/components/executor-host/HostRemoveDialog.vue'
import HostVerifyDialog from '@/components/executor-host/HostVerifyDialog.vue'
import SharedTotalConfirm from '@/components/executor-host/SharedTotalConfirm.vue'

const props = defineProps({
  assetId: { type: [Number, String], required: true },
  host: { type: String, default: '' },
  executor: { type: Object, required: true },
  // 所在的抽屜是否開著：關閉後才回來的讀取不再開對話框、也不接著做
  active: { type: Boolean, default: true },
})
// busy：retry｜takeOver｜空字串；action-error：寫在停下的框裡
const emit = defineEmits(['submitted', 'state-changed', 'busy', 'action-error'])
const { t } = useI18n()

const provisionOpen = ref(false)
const redeployOpen = ref(false)
const removeOpen = ref(false)
const verifyOpen = ref(false)
const prefill = ref(null)
const readopt = ref(false)
// { request, account }：等人確認的接管
const pending = ref(null)
const ack = ref(false)

const { result: precheck, loading: checking, canRun, problem, run, reset: resetPrecheck } = useHostJobPrecheck()
const { submitting, error, changed, submit, clear } = useHostJobSubmit()

const needsTotal = computed(() => !!pending.value && needsTotalConfirm(pending.value.request, precheck.value, changed.value))
const total = computed(() => (needsTotal.value ? changed.value?.total ?? precheck.value?.shared_key_total ?? null : null))
const totalReady = computed(() => total.value !== null && ack.value)
const shownError = computed(() => {
  if (error.value) return { title: error.value.title || t('executorHost.retry.failed'), body: error.value.body }
  return problem.value
})
// 接管前的第一次連線：讀不到登入帳號用密碼還是金鑰時，用兩者都涵蓋的說法
const accounts = ref([])
const firstContact = computed(() => {
  const item = precheck.value?.items?.[0]
  if (!item?.first_contact) return ''
  const login = accounts.value.find((a) => a.id === item.login_account?.id)
  if (!login) return t('executorHost.wizard.firstBody')
  return t(login.has_private_key ? 'executorHost.firstContact.oneKey' : 'executorHost.firstContact.one', { login: login.username })
})

/** 等待期間抽屜有沒有關閉、有沒有換到別台 */
function watchPlace() {
  const { assetId } = props
  return () => props.active && props.assetId === assetId
}

/** last：上一次停下、登錄已經退回的項目；帶入它的設定，免得重填 */
async function openProvision(last = null) {
  prefill.value = null
  if (last) {
    const here = watchPlace()
    emit('busy', 'retry')
    let job = null
    try {
      job = (await getHostJob(last.job_id)).data
    } catch {
      // 讀不到上一次的摘要：只帶項目上知道的設定
    }
    emit('busy', '')
    if (!here()) return
    prefill.value = provisionPrefill(last, job)
  }
  provisionOpen.value = true
}
function openRedeploy(options = {}) {
  readopt.value = options.readopt === true
  redeployOpen.value = true
}
function openRemove() {
  removeOpen.value = true
}

function openVerify() {
  verifyOpen.value = true
}

function askTakeOver(request, account) {
  clear()
  ack.value = false
  pending.value = { request, account }
  void checkPending()
}
async function checkPending() {
  const { request } = pending.value
  accounts.value = []
  // 先知道登入帳號的類型，第一次連線的提示才不會先寫一種、再換另一種
  const list = await listAssetAccounts(props.assetId, { skipErrorToast: true }).catch(() => null)
  if (pending.value?.request !== request) return
  accounts.value = list?.data || []
  void run(buildHostJobBody(request))
}
function closePending() {
  if (submitting.value) return
  pending.value = null
  resetPrecheck()
}

async function send() {
  if (submitting.value || !pending.value || !canRun.value || (needsTotal.value && !totalReady.value)) return
  const res = await submit(pending.value.request, total.value)
  if (!res) return
  if (changed.value) ack.value = false
  if (!res.ok) return
  closePending()
  emit('submitted', res.job)
}

/** 重試這一台。移除重新走一次確認；登錄已經不在的重新填建立對話框；來源要重新選的開重新部署對話框；其他直接送 */
async function retry(item) {
  emit('action-error', '')
  if (item.action === 'remove') {
    openRemove()
    return
  }
  if (!props.executor.configured) {
    await openProvision(item)
    return
  }
  const request = retryRequest(item, props.executor)
  if (!request) {
    openRedeploy({ readopt: item.adopt === true })
    return
  }
  const here = watchPlace()
  clear()
  emit('busy', 'retry')
  const res = await submit(request)
  emit('busy', '')
  if (!res || !here()) return
  if (res.ok) emit('submitted', res.job)
  else emit('action-error', joinSentences([error.value?.title, error.value?.body]) || t('executorHost.single.retryFailed'))
}

/** 接管上一次建立時遇到的同名帳號：選項沿用上一次，金鑰的選擇由那個工作的摘要取得 */
async function takeOver(item) {
  if (item.action !== 'provision') {
    openRedeploy({ readopt: true })
    return
  }
  emit('action-error', '')
  emit('busy', 'takeOver')
  const here = watchPlace()
  let request = null
  try {
    const { data } = await getHostJob(item.job_id)
    request = takeOverRequest(item, data)
  } catch {
    request = null
  } finally {
    emit('busy', '')
  }
  if (!here()) return
  if (request) askTakeOver(request, item.executor_username)
  else emit('action-error', t('executorHost.single.takeOverUnavailable'))
}

defineExpose({ openProvision, openRedeploy, openRemove, openVerify, retry, takeOver })
</script>
