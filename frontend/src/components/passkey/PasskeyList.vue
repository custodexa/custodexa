<template>
  <!-- passkey 清單（名稱、加入時間、最後使用、操作）。個人資料頁與管理端的
       帳號詳情共用；管理端只讀，以 show-actions=false 拿掉操作欄。
       登錄於另一個位址的那幾把標黃色標籤並轉為次要色。 -->
  <div
    class="pk-table"
    :class="{ 'pk-table--readonly': !showActions }"
    role="table"
    data-test="pk-table"
  >
    <div
      class="pk-tr pk-th"
      role="row"
    >
      <div role="columnheader">
        {{ t('passkey.profile.colName') }}
      </div>
      <div role="columnheader">
        {{ t('passkey.profile.colAdded') }}
      </div>
      <div role="columnheader">
        {{ t('passkey.profile.colLastUsed') }}
      </div>
      <div
        v-if="showActions"
        role="columnheader"
        class="pk-ops"
      >
        {{ t('passkey.profile.colActions') }}
      </div>
    </div>
    <div
      v-for="row in passkeys"
      :key="row.id"
      class="pk-tr"
      :class="rowClass(row)"
      role="row"
      data-test="pk-row"
    >
      <div
        class="pk-name"
        role="cell"
      >
        <span
          class="pk-name-text"
          data-test="pk-row-name"
        >{{ row.name }}</span>
        <el-tag
          v-if="!row.usable_now"
          type="warning"
          size="small"
          class="pk-tag"
          data-test="pk-row-old"
        >
          {{ t('passkey.profile.oldTag') }}
        </el-tag>
        <el-tag
          v-else-if="highlightId !== null && row.id === highlightId"
          type="success"
          size="small"
          class="pk-tag"
          data-test="pk-row-new"
        >
          {{ t('passkey.profile.newTag') }}
        </el-tag>
      </div>
      <div
        class="pk-nowrap"
        role="cell"
        data-test="pk-row-added"
      >
        {{ formatPasskeyTime(row.created_at) }}
      </div>
      <div
        class="pk-nowrap"
        role="cell"
        data-test="pk-row-last-used"
      >
        {{ row.last_used_at ? formatPasskeyTime(row.last_used_at) : t('passkey.profile.neverUsed') }}
      </div>
      <div
        v-if="showActions"
        class="pk-ops"
        role="cell"
      >
        <el-button
          v-preview-write
          link
          type="primary"
          data-test="pk-row-rename"
          @click="emit('rename', row)"
        >
          {{ t('passkey.profile.rename') }}
        </el-button>
        <el-button
          v-preview-write
          link
          type="danger"
          data-test="pk-row-delete"
          :disabled="deleteDisabled"
          @click="emit('delete', row)"
        >
          {{ t('passkey.profile.delete') }}
        </el-button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { useI18n } from 'vue-i18n'
import { formatPasskeyTime } from './passkeyShared'
import { previewWrite as vPreviewWrite } from '@/directives/previewWrite'

const props = defineProps({
  // 每項 { id, name, created_at, last_used_at, usable_now }
  passkeys: { type: Array, default: () => [] },
  // false：只讀（管理端），不顯示操作欄
  showActions: { type: Boolean, default: true },
  // 剛新增的那一把，標「新增」並淡綠底
  highlightId: { type: [Number, String], default: null },
  deleteDisabled: { type: Boolean, default: false },
})
const emit = defineEmits(['rename', 'delete'])
const { t } = useI18n()

function rowClass(row) {
  if (!row.usable_now) return 'pk-row-old'
  if (props.highlightId !== null && row.id === props.highlightId) return 'pk-row-new'
  return ''
}
</script>

<style scoped>
.pk-table {
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-sm);
  overflow: hidden;
  background-color: var(--ot-bg-surface);
}

.pk-tr {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 150px 150px 112px;
  align-items: center;
  min-height: 46px;
  border-bottom: 1px solid var(--ot-border-subtle);
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-primary);
}

.pk-table--readonly .pk-tr {
  grid-template-columns: minmax(0, 1fr) 150px 150px;
}

.pk-tr:last-child {
  border-bottom: none;
}

.pk-tr > div {
  padding: 8px 12px;
  min-width: 0;
}

.pk-th {
  min-height: 38px;
  background-color: var(--ot-bg-elevated);
  color: var(--ot-text-secondary);
}

.pk-name {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
}

.pk-name-text {
  overflow-wrap: anywhere;
}

.pk-tag {
  height: auto;
  min-height: 20px;
  white-space: normal;
  line-height: 1.4;
  padding: 1px 7px;
}

.pk-nowrap {
  white-space: nowrap;
}

.pk-ops {
  display: flex;
  justify-content: flex-end;
  gap: 14px;
  text-align: right;
}

.pk-ops .el-button + .el-button {
  margin-left: 0;
}

.pk-row-old,
.pk-row-old .pk-name-text {
  color: var(--ot-text-secondary);
}

.pk-row-new {
  background-color: color-mix(in srgb, var(--ot-success) 8%, transparent);
}
</style>
