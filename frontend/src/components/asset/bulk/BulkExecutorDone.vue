<template>
  <div data-test="executor-next">
    <h3
      ref="heading"
      tabindex="-1"
    >
      {{ tr(allowed ? 'next' : 'restricted') }}
    </h3>
    <p v-if="!allowed">
      {{ tr('noPermission') }}
    </p>
    <template v-else>
      <p>{{ tr('intro') }}</p>
      <output
        v-if="latest"
        class="submitted"
      >
        <JobLink
          :id="latest.id"
          :text="tr('progress', latest.n, latest)"
        />
      </output>
      <section
        v-for="g in groups"
        :key="g.id"
      >
        <strong>{{ tr(g.c ? 'attached' : 'missing', g.assets.length, { n: g.assets.length, account: g.c?.username }) }}</strong>
        <span
          v-if="g.c"
          class="badge"
          :class="{ deploy: g.c.deployable }"
        >{{ tr(g.c.deployable ? 'deploy' : 'attach') }}</span>
        <p>{{ g.c ? tr('source', undefined, { id: '#' + g.id, name: g.c.name }) : tr('missingNote') }}</p>
        <div class="selection">
          {{ tr(g.selected.length === g.assets.length ? 'whole' : 'selected', undefined, { n: g.selected.length }) }}
          <el-button
            link
            type="primary"
            :aria-expanded="g.expanded"
            @click="g.expanded = !g.expanded"
          >
            {{ tr('choose') }}
          </el-button>
        </div>
        <div
          v-if="g.expanded"
          class="list"
        >
          <table>
            <thead>
              <tr>
                <th>
                  <el-checkbox
                    :aria-label="tr('choose')"
                    :model-value="g.selected.length === g.assets.length"
                    :indeterminate="!!g.selected.length && g.selected.length < g.assets.length"
                    @change="g.selected = $event ? g.assets.map((a) => a.id) : []"
                  />
                </th>
                <th>{{ tr('name') }}</th>
                <th>{{ tr('host') }}</th>
                <th>{{ tr('job') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="a in g.assets"
                :key="a.id"
              >
                <td>
                  <el-checkbox
                    :model-value="g.selected.includes(a.id)"
                    :aria-label="a.name"
                    data-test="executor-asset"
                    @change="g.selected = $event ? [...g.selected, a.id] : g.selected.filter(id => id !== a.id)"
                  />
                </td>
                <td>{{ a.name }}</td>
                <td>{{ a.host }}</td>
                <td>
                  <JobLink
                    v-for="job in jobs[a.id]"
                    :id="job.id"
                    :key="job.id"
                    :text="tr('sent', undefined, job)"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="choices">
          <article
            v-for="option in actions(g)"
            :key="option.title"
          >
            <b>{{ tr(option.title, undefined, { account: g.c?.username }) }}</b>
            <p
              v-for="line in option.notes"
              :key="line"
            >
              {{ tr(line, undefined, { account: g.c?.username }) }}
            </p>
            <el-button
              v-if="option.action"
              :data-test="'executor-' + option.action"
              :disabled="!g.selected.length"
              @click="launch(g, option.action, $event)"
            >
              {{ tr(option.action, undefined, { n: g.selected.length }) }}
            </el-button>
          </article>
        </div>
      </section>
      <p v-if="nonSSH">
        {{ tr('nonSSH', nonSSH, { n: nonSSH }) }}
      </p>
      <p>{{ tr('close') }}</p>
      <HostBatchWizard
        v-model="open"
        :selected-ids="ids"
        :import-context="context"
        @submitted="submitted"
        @closed="restoreFocus"
      />
    </template>
  </div>
</template>
<script setup>
import { computed, ref, shallowRef } from 'vue'
import { useI18n } from 'vue-i18n'
import { can } from '@/composables/useCapabilities'
import HostBatchWizard from '@/components/executor-host/HostBatchWizard.vue'
import JobLink from '@/components/executor-host/JobLink.vue'
import { actionLabel } from '@/utils/executorHostText'
const props = defineProps({ results: { type: Array, required: true } })
const { t } = useI18n()
const tr = (key, quantity, params = {}) => t('assets.bulk.executor.' + key, params, quantity)
const allowed = computed(() => can('asset:executor-manage'))
const nonSSH = props.results.filter((a) => a.protocol !== 'ssh').length
function buildGroups() {
  const map = new Map()
  for (const a of props.results) {
    if (a.protocol !== 'ssh') continue
    const id = a.executor?.credential_id ?? 0
    if (!map.has(id)) map.set(id, { id, c: a.executor, assets: [], selected: [] })
    const g = map.get(id)
    g.assets.push(a)
    g.selected.push(a.id)
  }
  return [...map.values()].map((g) => ({ ...g, expanded: g.assets.length <= 10 }))
}
const groups = ref(buildGroups())
const readyNotes = {
  password: 'readyPassword',
  missing_public_key: 'readyMissing',
  invalid_account_name: 'readyInvalid',
}
function actions({ c }) {
  if (!c) return [{ title: 'create', notes: ['createNote'], action: 'provision' }]
  const reason = c.deploy_block_reason
  return [
    { title: 'ready', notes: [readyNotes[reason] || 'readyKey'], action: 'verify' },
    c.deployable
      ? { title: 'notReady', notes: ['redeployNote'], action: 'redeploy' }
      : { title: 'absent', notes: [reason + 'Reason', reason + 'Prepare'] },
  ]
}
const open = ref(false)
const context = ref(null)
const ids = ref([])
const jobs = ref({})
const latest = ref(null)
const opener = shallowRef(null)
const heading = ref(null)
function restoreFocus() {
  if (opener.value?.disabled) heading.value?.focus()
  else opener.value?.focus()
}
function launch(g, action, event) {
  opener.value = event.currentTarget
  ids.value = [...g.selected]
  context.value = {
    action,
    id: '#' + g.id,
    password: g.c?.deploy_block_reason === 'password',
    account: g.c?.username,
    n: ids.value.length,
    first: ids.value.every((id) => !jobs.value[id]?.some((job) => job.kind === 'redeploy')),
  }
  open.value = true
}
function submitted(job) {
  const action = actionLabel(context.value.action)
  latest.value = { id: job.id, action, kind: context.value.action, n: ids.value.length }
  for (const id of ids.value) {
    let history = jobs.value[id]
    if (history == null) {
      history = []
      jobs.value[id] = history
    }
    history.push(latest.value)
  }
  const g = groups.value.find((group) => group.assets.some((a) => a.id === ids.value[0]))
  g.selected = g.assets.filter((a) => !jobs.value[a.id]).map((a) => a.id)
  open.value = false
}
</script>
<style scoped>
section,
article {
  border: 1px solid var(--ot-border);
  padding: 12px;
  border-radius: var(--ot-radius-md);
  overflow-wrap: anywhere;
}
section {
  background: var(--ot-bg-surface);
  margin: 12px 0;
}
p {
  color: var(--ot-text-secondary);
  margin: 6px 0;
  line-height: 1.5;
}
.badge {
  margin-left: 10px;
  display: inline-block;
  font-size: 12px;
  padding: 2px 8px;
  border-radius: var(--ot-radius-sm);
  color: var(--ot-text-secondary);
  background: color-mix(in srgb, currentColor 12%, transparent);
}
.badge.deploy {
  color: var(--ot-success);
}
.submitted {
  display: block;
  padding: 10px 12px;
  border: 1px solid var(--ot-success);
  border-radius: var(--ot-radius-md);
  background: color-mix(in srgb, var(--ot-success) 10%, transparent);
  overflow-wrap: anywhere;
}
.choices {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 12px;
  margin-top: 12px;
}
article {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
}
article .el-button {
  margin-top: auto;
  white-space: normal;
  height: auto;
  max-width: 100%;
}
.selection {
  display: flex;
  gap: 12px;
}
.list {
  max-height: 240px;
  overflow: auto;
}
table {
  width: 100%;
  table-layout: fixed;
  border-collapse: collapse;
}
th,
td {
  text-align: left;
  padding: 5px;
  border-bottom: 1px solid var(--ot-border);
}
th {
  position: sticky;
  top: 0;
  background: var(--ot-bg-elevated);
}
th:first-child {
  width: 32px;
}
</style>
