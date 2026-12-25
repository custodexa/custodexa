<template>
  <div
    class="impact"
    aria-live="polite"
    data-test="severity-impact"
    :data-state="state"
  >
    <template v-if="state === 'loading'">
      {{ $t('systemAlerts.catalog.impact.loading') }}
    </template>
    <template v-else-if="state === 'failed'">
      {{ $t(sentence.loadFailed) }}
      <el-button
        link
        type="primary"
        class="impact__reload"
        data-test="severity-impact-reload"
        @click="load"
      >
        {{ $t('systemAlerts.catalog.impact.reload') }}
      </el-button>
    </template>
    <template v-else-if="state === 'noChannel'">
      {{ $t(sentence.noChannel) }}
    </template>
    <template v-else-if="state === 'same'">
      {{ $t(sentence.same, { level }) }}
    </template>
    <template v-else>
      <div>{{ $t(sentence.head, { level }) }}</div>
      <dl class="impact__rows">
        <template
          v-for="row in rows"
          :key="row.key"
        >
          <dt>{{ row.label }}</dt>
          <dd :data-test="`severity-impact-${row.key}`">
            <template v-if="row.groups">
              <i18n-t
                v-for="group in row.groups"
                :key="group.threshold"
                keypath="systemAlerts.catalog.impact.group"
                tag="div"
                scope="global"
              >
                <template #threshold>
                  <span class="impact__threshold">{{ thresholdLabel(group.threshold) }}</span>
                </template>
                <template #names>
                  {{ joinNames(group.names) }}
                </template>
              </i18n-t>
            </template>
            <template v-else>
              {{ row.text }}
            </template>
          </dd>
        </template>
      </dl>
    </template>
  </div>
</template>

<script setup>
// 調整分級之前的影響預覽：依各通道目前的設定，列出改了之後推送會怎麼變。
// 掛載時讀一次通道清單（對話框每次開啟都重新掛載）；讀不到不影響儲存。
import { computed, onMounted, ref } from 'vue'
import { getChannels } from '@/api/alerts'
import { CHANNEL_CHANGED_TYPE, groupByThreshold, levelInSentence, severityImpact, thresholdLabel } from '@/constants/systemAlertPush'
import { t } from '@/i18n'

// 對全部通道下結論的句子。「通知通道變更」另有一組：被變更的通道不受分級影響，要排除在外
const SENTENCES = {
  head: 'systemAlerts.catalog.impact.head',
  keepNone: 'systemAlerts.catalog.impact.keepNone',
  same: 'systemAlerts.catalog.impact.same',
  noChannel: 'systemAlerts.catalog.impact.noChannel',
  loadFailed: 'systemAlerts.catalog.impact.loadFailed',
}
const CHANNEL_CHANGED_SENTENCES = {
  head: 'systemAlerts.catalog.impact.channelChanged.head',
  keepNone: 'systemAlerts.catalog.impact.channelChanged.keepNone',
  same: 'systemAlerts.catalog.impact.channelChanged.same',
  noChannel: 'systemAlerts.catalog.impact.channelChanged.noChannel',
  loadFailed: 'systemAlerts.catalog.impact.channelChanged.loadFailed',
}

const props = defineProps({
  type: { type: String, required: true },
  from: { type: String, required: true },
  to: { type: String, required: true },
})

const sentence = computed(() => (props.type === CHANNEL_CHANGED_TYPE ? CHANNEL_CHANGED_SENTENCES : SENTENCES))
const channels = ref(null)
const loading = ref(false)

const load = async () => {
  loading.value = true
  channels.value = null
  try {
    const resp = await getChannels({ skipErrorToast: true })
    const list = Array.isArray(resp) ? resp : resp?.data
    // 形狀不對視為讀不到，不當成沒有通道
    channels.value = Array.isArray(list) ? list : null
  } catch {
    channels.value = null
  } finally {
    loading.value = false
  }
}

const level = computed(() => levelInSentence(props.to))
const impact = computed(() => (channels.value ? severityImpact(channels.value, props.from, props.to) : null))
const state = computed(() => {
  if (loading.value) return 'loading'
  const i = impact.value
  if (!i) return 'failed'
  if (i.enabled === 0) return 'noChannel'
  return i.lose.length || i.gain.length ? 'changed' : 'same'
})

const joinNames = (names) => names.join(t('common.listSeparator'))
const rows = computed(() => {
  const i = impact.value
  const grouped = ['lose', 'gain', 'never']
    .filter((key) => i[key].length)
    .map((key) => ({
      key,
      label: t(`systemAlerts.catalog.impact.${key}`, { count: i[key].length }),
      groups: groupByThreshold(i[key]),
    }))
  if (i.keep.length) {
    grouped.push({
      key: 'keep',
      label: t('systemAlerts.catalog.impact.keep', { count: i.keep.length }),
      text: joinNames(i.keep.map((ch) => ch.name)),
    })
  } else if (!i.gain.length) {
    // 改了之後一個通道都不剩
    grouped.push({
      key: 'keep',
      label: t('systemAlerts.catalog.impact.keepNoneLabel'),
      text: t(sentence.value.keepNone),
    })
  }
  return grouped
})

onMounted(load)
</script>

<style scoped>
.impact {
  padding: var(--ot-space-sm) var(--ot-space-md);
  font-size: var(--ot-font-size-sm);
  line-height: 1.65;
  color: var(--ot-text-primary);
  background: var(--ot-primary-dim);
  border: 1px solid var(--ot-primary-sunken);
  border-radius: var(--ot-radius-sm);
}

.impact__rows {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 6px 14px;
  margin: 6px 0 0;
}

.impact__rows dt {
  font-weight: 600;
}

.impact__rows dd {
  margin: 0;
  overflow-wrap: anywhere;
}

.impact__threshold {
  color: var(--ot-text-secondary);
}

.impact__reload {
  margin-left: var(--ot-space-sm);
  vertical-align: baseline;
}
</style>
