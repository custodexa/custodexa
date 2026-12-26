<!--
  WizardCheckStep：批次精靈第 2 步，送出前檢查的結果。
  台數、原因分組與來源限定的分類全部取自伺服器回應；這裡只分頁與篩選逐台列。
-->
<template>
  <div class="check">
    <HostNotice
      v-if="result.unavailable_count > 0"
      tone="danger"
      :title="t('executorHost.wizard.unavailableTitle', { n: result.unavailable_count }, result.unavailable_count)"
      data-test="check-unavailable"
    >
      <p>{{ t('executorHost.wizard.unavailableBody', { n: result.unavailable_count, m: result.run_count + result.skip_count }, result.unavailable_count) }}</p>
    </HostNotice>

    <div class="tiles">
      <div
        v-for="tile in tiles"
        :key="tile.key"
        class="tile"
        :data-test="`check-${tile.key}`"
      >
        <span
          class="num"
          :class="{ ok: tile.key === 'run' && tile.n > 0 }"
        >{{ fmt(tile.n) }}</span>
        <span class="cap">{{ tile.label }}</span>
      </div>
    </div>

    <p
      v-if="result.run_count === 0 && !result.unavailable_count"
      class="warn"
      data-test="check-nothing"
    >
      {{ t('executorHost.wizard.nothingToRun') }}
    </p>

    <template v-if="result.source">
      <HostCountTable
        :head="t('executorHost.wizard.src.title')"
        :rows="sourceRows"
        data-test="check-source"
      />
      <div
        v-if="result.source.unknown > 0"
        class="field"
        data-test="check-unknown"
      >
        <div class="field-label">
          {{ t('executorHost.wizard.unk.title', { c: result.source.unknown }, result.source.unknown) }}
        </div>
        <ChoiceCards
          :cards="unknownCards"
          :columns="3"
          :model-value="unknownMode"
          :label="t('executorHost.wizard.unk.title', { c: result.source.unknown }, result.source.unknown)"
          :disabled="loading"
          @update:model-value="(v) => emit('update:unknownMode', v)"
        />
      </div>
    </template>

    <HostCountTable
      v-if="reasonRows.length"
      :head="t('executorHost.wizard.skipReason')"
      :rows="reasonRows"
      data-test="check-reasons"
    />

    <p v-if="action === 'attach' && result.skip_count">
      {{ t('executorHost.attach.skips') }}
    </p>
    <HostNotice
      v-if="jobContext && action === 'redeploy'"
      :title="t('assets.bulk.executor.unknown')"
    >
      {{ t('executorHost.attach.accountCheck', { account: jobContext.account || '—' }) }}
    </HostNotice>
    <HostNotice
      v-if="result.first_contact_count > 0 && (password || action === 'attach' || (jobContext && action === 'redeploy'))"
      :tone="password ? 'warning':'info'"
      :title="t('executorHost.attach.first', { n: result.first_contact_count }, result.first_contact_count)"
      data-test="check-first"
    >
      {{ t('executorHost.attach.' + firstHint, { n: result.first_contact_count }, result.first_contact_count) }}
    </HostNotice>
    <HostNotice
      v-else-if="result.first_contact_count > 0"
      :title="t('executorHost.wizard.firstTitle', { n: result.first_contact_count }, result.first_contact_count)"
      data-test="check-first"
    >
      <p>{{ t(action === 'verify' ? 'executorHost.wizard.firstBodyVerify' : 'executorHost.wizard.firstBody') }}</p>
    </HostNotice>
    <HostNotice
      v-if="action === 'provision'"
      quiet
      :title="t('executorHost.wizard.laterTitle')"
      data-test="check-later"
    >
      <p>{{ t('executorHost.wizard.laterBody') }}</p>
    </HostNotice>

    <el-radio-group
      v-model="filter"
      size="small"
      data-test="check-filter"
    >
      <el-radio-button value="all">
        {{ t('executorHost.wizard.filter.all', { n: result.items.length }) }}
      </el-radio-button>
      <el-radio-button value="run">
        {{ t('executorHost.wizard.filter.run', { n: result.run_count }) }}
      </el-radio-button>
      <el-radio-button value="skip">
        {{ t('executorHost.wizard.filter.skip', { n: result.skip_count }) }}
      </el-radio-button>
    </el-radio-group>

    <el-table
      :data="pageRows"
      row-key="key"
      size="small"
      data-test="check-table"
    >
      <el-table-column
        :label="t('executorHost.wizard.col.asset')"
        min-width="260"
      >
        <template #default="{ row }">
          <div class="asset">
            {{ row.asset.name }}
          </div>
          <div class="host">
            {{ row.asset.host }}
          </div>
        </template>
      </el-table-column>
      <el-table-column
        v-if="action !== 'attach'"
        :label="t('executorHost.wizard.col.login')"
        width="170"
      >
        <template #default="{ row }">
          <span :class="{ mono: !!row.login_account }">{{ loginText(row) }}</span>
        </template>
      </el-table-column>
      <el-table-column
        :label="t('executorHost.wizard.col.result')"
        min-width="250"
      >
        <template #default="{ row }">
          <StatusTag :type="row.result === 'run' ? 'success' : 'info'">
            {{ t(row.result === 'run' ? 'executorHost.wizard.res.run' : 'executorHost.wizard.res.skip') }}
          </StatusTag>
          <span class="res">{{ resultText(row) }}</span>
        </template>
      </el-table-column>
    </el-table>
    <div class="pager">
      <span class="range">{{ rangeText }}</span>
      <el-pagination
        v-model:current-page="page"
        :page-size="PAGE_SIZE"
        :total="rows.length"
        layout="prev, pager, next"
        size="small"
        background
      />
    </div>
  </div>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { joinList, joinSentences, reasonView } from '@/utils/executorHostText'
import ChoiceCards from '@/components/executor-host/ChoiceCards.vue'
import HostCountTable from '@/components/executor-host/HostCountTable.vue'
import HostNotice from '@/components/executor-host/HostNotice.vue'
import StatusTag from '@/components/executor-host/StatusTag.vue'

const PAGE_SIZE = 20
const SOURCE_UNKNOWN = 'EXECUTOR_HOST_SKIP_SOURCE_UNKNOWN'
const props = defineProps({
  result: { type: Object, required: true },
  action: { type: String, required: true },
  attachment: { type: Object, default: null },
  password: Boolean,
  jobContext: { type: Object, default: null },
  unknownMode: { type: String, default: 'skip' },
  loading: { type: Boolean, default: false },
})
const emit = defineEmits(['update:unknownMode'])

const { t, locale } = useI18n()
const firstHint = computed(() => {
  if (props.action === 'attach') return props.password ? 'firstPassword' : 'firstKey'
  if (props.password) return 'verifyPassword'
  return props.jobContext?.categoryKey === 'login_failed' ? 'againHint' : 'firstDeploy'
})
const fmt = (n) => new Intl.NumberFormat(locale.value).format(n || 0)
const filter = ref('all')
const page = ref(1)

const tiles = computed(() => [
  { key: 'run', n: props.result.run_count, label: t('executorHost.wizard.willRun') },
  { key: 'skip', n: props.result.skip_count, label: t('executorHost.wizard.willSkip') },
  ...(props.result.first_contact_count == null
    ? []
    : [{ key: 'firstContact', n: props.result.first_contact_count, label: t('executorHost.wizard.firstContact') }]),
])
// 「不知道目前的來源限定」已在來源限定那一塊列出台數與處理方式，不再列一次
const reasonRows = computed(() => (props.result.skip_reasons || [])
  .filter((r) => !(props.result.source?.unknown > 0 && r.reason_code === SOURCE_UNKNOWN))
  .map((r) => {
    const view = skipView(r.reason_code)
    return { key: r.reason_code, title: view.title, desc: view.detail, n: r.count }
  }))
const sourceRows = computed(() => {
  const s = props.result.source
  return [
    {
      key: 'restricted',
      title: t('executorHost.wizard.src.restricted'),
      desc: joinSentences([
        t('executorHost.wizard.src.restrictedDesc'),
        s.restricted_outdated ? t('executorHost.wizard.src.outdatedDesc', { d: s.restricted_outdated }) : '',
      ]),
      n: s.restricted,
    },
    { key: 'unrestricted', title: t('executorHost.wizard.src.unrestricted'), desc: t('executorHost.wizard.src.unrestrictedDesc'), n: s.unrestricted },
    { key: 'unknown', title: t('executorHost.wizard.src.unknown'), desc: t('executorHost.wizard.src.unknownDesc'), n: s.unknown },
  ]
})
const unknownCards = computed(() => {
  const c = props.result.source.unknown
  const n = props.result.source_list_count
  return [
    { key: 'skip', title: t('executorHost.wizard.unk.skip'), tag: t('executorHost.wizard.unk.default'), desc: t('executorHost.wizard.unk.skipDesc', { c }, c) },
    {
      key: 'apply',
      title: n ? t('executorHost.source.apply', { n }, n) : t('executorHost.source.applyEmpty'),
      desc: n ? t('executorHost.wizard.unk.applyDesc', { c }, c) : t('executorHost.restrict.empty'),
      disabled: !n,
    },
    { key: 'none', title: t('executorHost.source.none'), desc: t('executorHost.wizard.unk.noneDesc') },
  ]
})

const rows = computed(() => props.result.items
  .filter((i) => filter.value === 'all' || i.result === filter.value)
  .map((i) => ({ ...i, key: i.asset.id })))
const pageRows = computed(() => rows.value.slice((page.value - 1) * PAGE_SIZE, page.value * PAGE_SIZE))
const rangeText = computed(() => {
  const total = rows.value.length
  const from = total ? (page.value - 1) * PAGE_SIZE + 1 : 0
  return t('executorHost.range', { from, to: Math.min(page.value * PAGE_SIZE, total), total: fmt(total) })
})
watch(filter, () => { page.value = 1 })
watch(rows, (r) => {
  const last = Math.max(1, Math.ceil(r.length / PAGE_SIZE))
  if (page.value > last) page.value = last
})

function loginText(row) {
  if (row.login_account) return row.login_account.username || '—'
  // 測試登入不用登入帳號；其餘情形看不到帳號的人只知道有沒有可用的
  return props.action !== 'verify' && row.login_account_available ? t('executorHost.login.available') : '—'
}
function sourceText(row) {
  const R = 'executorHost.wizard.res'
  if (row.source_applied === 'keep') {
    if (row.source_state === 'restricted') return t(row.source_outdated ? `${R}.keepOutdated` : `${R}.keepRestricted`, { n: row.source_count }, row.source_count)
    return row.source_state === 'unrestricted' ? t(`${R}.keepNone`) : ''
  }
  if (props.action !== 'redeploy') return ''
  if (row.source_applied === 'apply') return t(`${R}.apply`, { n: props.result.source_list_count }, props.result.source_list_count)
  return row.source_applied === 'none' ? t(`${R}.none`) : ''
}
function skipView(code) {
  const key = {
    EXECUTOR_HOST_SKIP_EXECUTOR_EXISTS: 'exists',
    EXECUTOR_HOST_SKIP_PLATFORM_UNSUPPORTED: 'platform',
    EXECUTOR_HOST_SKIP_ACCOUNT_NAME_TAKEN: 'taken',
  }[code]
  if (!key || props.action !== 'attach') return reasonView(code)
  const account = props.attachment?.username
  return {
    title: t('executorHost.attach.' + key, { account }),
    detail: t('executorHost.attach.' + key + 'Hint', { account }),
  }
}
function resultText(row) {
  if (row.result !== 'run') return skipView(row.reason_code).title
  return joinList([
    sourceText(row),
    row.first_contact ? t('executorHost.wizard.res.first') : '',
    row.pending_host_decision ? t('executorHost.wizard.res.pending') : '',
  ])
}
</script>

<style scoped>
.check,
.field {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.field {
  gap: 6px;
}

.field-label {
  font-size: var(--ot-font-size-sm);
  font-weight: 600;
}

.tiles {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.tile {
  display: flex;
  flex-direction: column;
  min-width: 110px;
  padding: 10px 14px;
  background: var(--ot-bg-surface);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

.num {
  font-size: 22px;
  font-weight: 700;
  line-height: 1.35;
}

.num.ok {
  color: var(--ot-success);
}

.cap,
.res,
.range {
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
}

.res {
  margin-left: 6px;
}

.warn {
  margin: 0;
  color: var(--ot-warning);
}

.asset,
.host {
  overflow-wrap: anywhere;
}

.host {
  font-family: var(--ot-font-mono);
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.mono {
  font-family: var(--ot-font-mono);
}

.pager {
  display: flex;
  flex-wrap: wrap;
  gap: var(--ot-space-sm);
  align-items: center;
  justify-content: flex-end;
}
</style>
