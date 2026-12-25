<!-- HostCountTable：一欄標題加說明、一欄台數的小表。略過原因、來源限定與移除的情形共用。 -->
<template>
  <table class="count-table">
    <thead>
      <tr>
        <th scope="col">
          {{ head }}
        </th>
        <th
          scope="col"
          class="n"
        >
          {{ t('executorHost.wizard.hosts') }}
        </th>
      </tr>
    </thead>
    <tbody>
      <tr
        v-for="row in rows"
        :key="row.key"
        :data-test="`count-row-${row.key}`"
      >
        <td>
          <strong>{{ row.title }}</strong>
          <div
            v-if="row.desc"
            class="desc"
          >
            {{ row.desc }}
          </div>
        </td>
        <td class="n">
          {{ row.n }}
        </td>
      </tr>
    </tbody>
  </table>
</template>

<script setup>
import { useI18n } from 'vue-i18n'

defineProps({
  head: { type: String, required: true },
  // { key, title, desc, n }
  rows: { type: Array, required: true },
})
const { t } = useI18n()
</script>

<style scoped>
.count-table {
  width: 100%;
  font-size: var(--ot-font-size-sm);
  border-spacing: 0;
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
}

th {
  padding: 8px 12px;
  font-weight: 500;
  color: var(--ot-text-secondary);
  text-align: left;
}

td {
  padding: 9px 12px;
  line-height: 1.6;
  vertical-align: top;
  overflow-wrap: anywhere;
  border-top: 1px solid var(--ot-border-subtle);
}

.n {
  width: 84px;
  font-weight: 600;
  text-align: right;
}

.desc {
  color: var(--ot-text-secondary);
}
</style>
