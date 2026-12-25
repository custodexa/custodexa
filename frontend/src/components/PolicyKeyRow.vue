<template>
  <!-- 設定列的第一層：標籤、控制項、單位、資訊鈕，沒有別的。
       規範條號、要求值、偏離原因與機制解說一律只在抽屜裡——第一層每多一句話，
       管理者就要多讀一次才知道自己在設什麼 -->
  <div
    class="policy-row"
    :class="{ 'policy-row-text': policy.type === 'text' || policy.type === 'timezone' }"
  >
    <div class="policy-label">
      <!-- 偏離標示不只靠顏色：點是視覺，title 與 aria-label 是文字，
           灰階列印與螢幕報讀各有一條路讀到同一件事 -->
      <span
        v-if="deviating"
        class="policy-deviation-dot"
        :title="$t('policyKeySections.deviationMark')"
        :aria-label="$t('policyKeySections.deviationMark')"
        :data-test="`policy-deviation-${policy.key}`"
      />
      <span class="policy-label-text">{{ label }}</span>
    </div>

    <div class="policy-control">
      <!-- 允許空值的數值鍵是三態（未設定／0／N）：清空輸入框回到未設定，
           而不是被夾成 0——0 在這類鍵上是另一個有意義的設定值。
           空白時以 placeholder 明示「未設定」，不讓空框看起來像載入失敗 -->
      <el-input-number
        v-if="policy.type === 'int'"
        :model-value="value"
        :min="policyMin(policy)"
        :max="policy.max || 99999"
        :step="1"
        step-strictly
        :value-on-clear="allowsEmpty(policy) ? null : undefined"
        :placeholder="allowsEmpty(policy) ? $t('policyValue.unset') : ''"
        :aria-label="label"
        @update:model-value="$emit('update:value', policy.key, $event)"
      />
      <!-- 時區型（業務時區）：可搜尋的時區選單與切日說明。開關關閉時仍可設定 -->
      <DailyReviewTimezoneField
        v-else-if="policy.type === 'timezone'"
        :value="value"
        :label="label"
        :enabled="formValues.daily_review_enabled !== false"
        @update:value="$emit('update:value', policy.key, $event)"
      />
      <el-switch
        v-else-if="policy.type === 'bool'"
        :model-value="value"
        :aria-label="label"
        @update:model-value="$emit('update:value', policy.key, $event)"
      />
      <el-radio-group
        v-else-if="policy.type === 'enum'"
        :model-value="value"
        @update:model-value="$emit('update:value', policy.key, $event)"
      >
        <el-radio-button
          v-for="option in policy.enum_order"
          :key="option"
          :value="option"
        >
          {{ enumLabel(policy, option) }}
        </el-radio-button>
      </el-radio-group>
      <!-- 文字型：多行鍵給可長高的輸入框，單行鍵給一般輸入框。
           刻意不綁原生 maxlength——它以 UTF-16 單位計，補充平面字元每個算兩格，
           會在後端仍接受的長度就把使用者的輸入截掉。字數改以下方計數呈現 -->
      <div
        v-else-if="policy.type === 'text'"
        class="policy-text"
      >
        <el-input
          v-if="policy.multiline"
          type="textarea"
          :autosize="{ minRows: 5, maxRows: 12 }"
          :model-value="value"
          :aria-label="label"
          @update:model-value="$emit('update:value', policy.key, $event)"
        />
        <el-input
          v-else
          :class="{ 'is-rejected': sourceRejected }"
          :model-value="value"
          :aria-label="label"
          @update:model-value="$emit('update:value', policy.key, $event)"
        />
        <!-- 超出上限只變色不擋輸入：擋輸入等於在使用者貼上長文時靜默丟字，
             長度的權威判定在後端，這裡只把「會被退回」先講出來 -->
        <span
          class="policy-counter"
          :class="{ 'policy-counter-over': textLength(value) > policy.max_length }"
        >{{ $t('bannerText.counter', {
          count: textLength(value),
          max: policy.max_length,
        }) }}</span>
      </div>
      <!-- 主機特權群組清單的解析預覽：只供呈現，會被後端拒收的項目標成警示 -->
      <div
        v-if="groupPreview"
        class="policy-group-preview"
        data-test="group-preview"
      >
        <span class="policy-help-inline">{{ $t('hostInventory.policyPreview.label') }}</span>
        <span
          v-if="!groupPreview.items.length"
          data-test="group-preview-empty"
        >{{ $t('hostInventory.policyPreview.empty') }}</span>
        <template v-else>
          <el-tag
            v-for="item in groupPreview.items"
            :key="item.name"
            size="small"
            :type="item.problem ? 'danger' : 'info'"
            :effect="item.problem ? 'light' : 'plain'"
            :title="item.problem ? $t(`hostInventory.policyPreview.${item.problem}`) : ''"
            data-test="group-preview-item"
            :data-problem="item.problem || undefined"
          >
            <template
              v-for="(seg, i) in visibleName(item.name).segments"
              :key="i"
            >
              <span :class="{ 'policy-esc': seg.escaped }">{{ seg.text }}</span>
            </template>
          </el-tag>
        </template>
        <span
          v-if="groupPreview.rejected"
          class="policy-help policy-help-error"
          role="alert"
          data-test="group-preview-rejected"
        >{{ $t('hostInventory.policyPreview.rejected') }}</span>
      </div>
      <SourceAddressPreview
        v-if="policy.key === SOURCE_ADDRESSES_POLICY_KEY && policy.type === 'text'"
        :value="value"
        @info="$emit('info')"
      />
      <span
        v-if="unit"
        class="policy-unit"
      >{{ unit }}</span>
      <!-- 資料保留鍵的下限：提示常駐，輸入 1..min-1 時換成紅字錯誤。
           不夾值、不改使用者輸入，儲存鈕由父層依同一判定停用 -->
      <span
        v-if="floorViolated"
        class="policy-help policy-help-error"
        role="alert"
        :data-test="`retention-floor-error-${policy.key}`"
      >{{ $t('policyForm.retentionFloorError') }}</span>
      <span
        v-else-if="hasFloor"
        class="policy-help"
        :data-test="`retention-floor-hint-${policy.key}`"
      >{{ $t('policyForm.retentionFloorHint') }}</span>
      <!-- 錄影故障阻擋開關：關閉不是靜默放寬 -->
      <span
        v-if="policy.key === 'recording_failclose_enabled'"
        class="policy-help"
        data-test="failclose-off-notice"
      >{{ $t('policyForm.failCloseOffNotice') }}</span>
      <!-- 兩步驟驗證強制範圍：只有 passkey 算不算、管理者為什麼一定要驗證器 App（J-1） -->
      <span
        v-if="policy.key === 'mfa_required'"
        class="policy-help"
        data-test="mfa-required-notice"
      >{{ $t('passkey.admin.policyMfaNote') }}</span>
    </div>

    <div class="policy-actions">
      <el-button
        link
        :aria-label="`${$t('policyDrawer.info')}：${label}`"
        :data-test="`policy-info-${policy.key}`"
        @click="$emit('info')"
      >
        <el-icon><Info /></el-icon>
      </el-button>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { Info } from 'lucide-vue-next'
import {
  allowsEmpty,
  enumLabel,
  hasRetentionFloor,
  policyLabel,
  policyMin,
  policyUnit,
  retentionFloorViolated,
} from '@/utils/policyFormat'
import DailyReviewTimezoneField from './daily-review/DailyReviewTimezoneField.vue'
import { visibleName } from '@/utils/visibleName'
import SourceAddressPreview from './executor-host/SourceAddressPreview.vue'
import { SOURCE_ADDRESSES_POLICY_KEY, parseSourceAddresses } from '@/utils/sourceAddressPreview'
import { HOST_GROUPS_POLICY_KEY, parseGroupList } from '@/utils/hostGroupPreview'

const props = defineProps({
  policy: { type: Object, required: true },
  // 編輯中的值（int→number、bool→boolean、其餘 string）；寫入權在父層
  value: { type: [String, Number, Boolean], default: '' },
  // 對任一生效政策組偏離（同一鍵偏離多組只算一次，父層已收斂）
  deviating: { type: Boolean, default: false },
  // 同頁其他鍵的編輯中值（只讀）：少數控制項的呈現取決於相鄰設定
  formValues: { type: Object, default: () => ({}) },
})

defineEmits(['update:value', 'info'])

const label = computed(() => policyLabel(props.policy))
const unit = computed(() => policyUnit(props.policy))
const groupPreview = computed(() =>
  props.policy.key === HOST_GROUPS_POLICY_KEY && props.policy.type === 'text' ? parseGroupList(props.value) : null
)
const sourceRejected = computed(() => props.policy.key === SOURCE_ADDRESSES_POLICY_KEY && parseSourceAddresses(props.value).rejected)
const hasFloor = computed(() => hasRetentionFloor(props.policy))
const floorViolated = computed(() => retentionFloorViolated(props.policy, props.value))

// 字數以 Unicode code point 計，與後端上限同一口徑；
// String.length 是 UTF-16 單位，補充平面字元會被算成兩個
const textLength = (value) => Array.from(value || '').length
</script>

<style scoped>
.policy-row {
  display: grid;
  grid-template-columns: 260px minmax(220px, 1fr) 40px;
  align-items: center;
  gap: var(--ot-space-md);
  padding: var(--ot-space-sm) 0;
}

/* 文字型鍵的輸入框吃掉整條剩餘寬度——2000 字的內文擠在數值欄寬裡是讀不動的 */
.policy-row-text {
  align-items: start;
}

.policy-label {
  display: flex;
  align-items: center;
  gap: var(--ot-space-xs);
  color: var(--ot-text-primary);
}

.policy-deviation-dot {
  flex: none;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background-color: var(--el-color-warning);
}

.policy-control {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--ot-space-sm);
}

.policy-text {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
  width: 100%;
}

.policy-text .is-rejected :deep(.el-input__wrapper) {
  box-shadow: 0 0 0 1px var(--ot-danger) inset;
}

.policy-counter {
  align-self: flex-end;
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.policy-counter-over {
  color: var(--ot-danger);
}

.policy-group-preview {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--ot-space-xs);
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.policy-esc {
  color: var(--ot-warning);
  font-family: var(--ot-font-mono, monospace);
}

.policy-unit {
  color: var(--ot-text-secondary);
  font-size: var(--ot-font-size-sm);
}

.policy-help {
  flex-basis: 100%;
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.policy-help-error {
  color: var(--ot-danger);
}

.policy-actions {
  display: flex;
  justify-content: flex-end;
  color: var(--ot-text-secondary);
}

@media (max-width: 900px) {
  .policy-row {
    grid-template-columns: 1fr 40px;
    align-items: start;
  }
}
</style>
