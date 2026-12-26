<template>
  <el-dialog
    :model-value="modelValue"
    :title="t(`${copyPrefix}.title`)"
    width="560px"
    :close-on-click-modal="false"
    @update:model-value="close"
  >
    <div class="rotate-body">
      <p
        class="summary"
        data-test="rotate-summary"
      >
        {{ t(`${copyPrefix}.summary`, { count: totalCount }, totalCount) }}
      </p>
      <ExecutorNoticeBox
        v-if="executorCount > 0"
        tone="warning"
        :title="t(`${copyPrefix}.executorTitle`, { count: executorCount }, executorCount)"
        data-test="rotate-executor-hint"
      >
        <p>{{ t(`${copyPrefix}.executorBody`, { count: executorCount }, executorCount) }}</p>
      </ExecutorNoticeBox>
      <!-- 範圍外台數取自伺服器：送出前先讓人知道這一次會碰到不在自己範圍內的主機 -->
      <el-alert
        v-if="outOfScopeCount > 0"
        type="warning"
        :closable="false"
        show-icon
        :title="t(`${copyPrefix}.outOfScopeHint`, { total: totalCount, out: outOfScopeCount }, outOfScopeCount)"
        data-test="rotate-out-of-scope-hint"
      />

      <el-form
        label-position="top"
        @submit.prevent
      >
        <el-form-item :label="t(`${copyPrefix}.modeLabel`)">
          <el-radio-group
            v-model="form.mode"
            class="mode-group"
            data-test="rotate-mode"
          >
            <div
              class="mode-card"
              :class="{ selected: form.mode === 'group' }"
            >
              <el-radio value="group">
                {{ t('enum.credentialRotationMode.group') }}
              </el-radio>
              <span class="mode-hint">
                {{ t(`${copyPrefix}.groupHint`,
                     { count: groupCount, name: credentialName }, groupCount) }}
              </span>
            </div>
            <div
              class="mode-card"
              :class="{ selected: form.mode === 'split' }"
            >
              <el-radio value="split">
                {{ t('enum.credentialRotationMode.split') }}
              </el-radio>
              <span class="mode-hint">{{ t(`${copyPrefix}.splitHint`) }}</span>
              <el-alert
                v-if="form.mode === 'split'"
                type="error"
                :closable="false"
                show-icon
                data-test="split-warning"
                :title="t(`${copyPrefix}.splitWarning`, { name: credentialName })"
              />
            </div>
          </el-radio-group>
        </el-form-item>

        <section
          v-if="isKey"
          class="key-steps"
        >
          <strong>{{ t('credentials.rotateDialog.key.doTitle') }}</strong>
          <ol>
            <li>{{ t('credentials.rotateDialog.key.do1') }}</li>
            <li>{{ t('credentials.rotateDialog.key.do2') }}</li>
            <li>{{ t('credentials.rotateDialog.key.do3') }}</li>
          </ol>
        </section>
        <template v-else>
          <el-form-item :label="t('credentials.rotateDialog.length')">
            <div class="length-row">
              <el-input-number
                v-model="form.password_length"
                :min="PASSWORD_LENGTH_MIN"
                :max="PASSWORD_LENGTH_MAX"
                data-test="rotate-length"
              />
              <span class="hint">{{ t('credentials.rotateDialog.lengthHint') }}</span>
            </div>
          </el-form-item>

          <el-form-item :label="t('credentials.rotateDialog.chars')">
            <div class="char-row">
              <el-checkbox
                v-model="form.include_symbol"
                data-test="rotate-include-symbol"
              >
                {{ t('credentials.rotateDialog.includeSymbol') }}
              </el-checkbox>
              <el-checkbox
                v-model="form.exclude_ambiguous"
                data-test="rotate-exclude-ambiguous"
              >
                {{ t('credentials.rotateDialog.excludeAmbiguous') }}
              </el-checkbox>
            </div>
          </el-form-item>
        </template>
      </el-form>
    </div>

    <template #footer>
      <el-button
        data-test="rotate-cancel"
        @click="close(false)"
      >
        {{ t('common.cancel') }}
      </el-button>
      <el-button
        type="primary"
        :loading="submitting"
        data-test="rotate-submit"
        @click="submit"
      >
        {{ t(`${copyPrefix}.submit`) }}
      </el-button>
    </template>

    <CredentialImpactDialog
      :model-value="impactVisible"
      operation="rotate"
      :secret-type="secretType"
      :credential-name="credentialName"
      :username="username"
      :assets="bindings"
      :in-scope-count="impact?.inScopeCount || 0"
      :out-of-scope-count="impact?.outOfScopeCount || 0"
      :epoch="impactEpoch"
      :loading="impactWorking"
      @confirm="confirmImpact"
      @cancel="flow.cancel()"
    />
  </el-dialog>
</template>

<script setup>
/**
 * 共用憑證的改密對話框（設計稿 07）。
 *
 * 兩個模式的差別不只是密碼怎麼生成：「每台各自隨機」在成功後會解除共用關係，
 * 那是不可復原的結構改變，故它的後果寫在選項旁而不是送出後的確認框裡——
 * 操作者要在選之前就看見。
 */
import { computed, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { startCredentialRotation } from '@/api/credentials'
import CredentialImpactDialog from './CredentialImpactDialog.vue'
import ExecutorNoticeBox from '@/components/asset/ExecutorNoticeBox.vue'
import { skipImpactConflictToast, useCredentialImpactFlow } from '@/composables/useCredentialImpactFlow'
import {
  PASSWORD_LENGTH_MIN,
  PASSWORD_LENGTH_MAX,
  PASSWORD_LENGTH_DEFAULT,
} from '@/constants/credentials'

const props = defineProps({
  modelValue: { type: Boolean, default: false },
  secretType: { type: String, default: 'password' },
  credentialId: { type: [Number, String], default: 0 },
  credentialName: { type: String, default: '' },
  // 範圍內的掛載列數；範圍化檢視者看不到範圍外的列
  bindingCount: { type: Number, default: 0 },
  // 範圍外台數（伺服器標示；沒有則為 0）
  outOfScopeCount: { type: Number, default: 0 },
  // 範圍內掛載列，確認對話框據此列出清單
  bindings: { type: Array, default: () => [] },
  username: { type: String, default: '' },
  // 這組秘密作為堡壘機專用帳號的主機台數（0＝不是專用帳號）
  executorCount: { type: Number, default: 0 },
})

const emit = defineEmits(['update:modelValue', 'submitted'])

const { t } = useI18n()

const submitting = ref(false)
const isKey = computed(() => props.secretType === 'ssh_key')
const copyPrefix = computed(() => isKey.value ? 'credentials.rotateDialog.key' : 'credentials.rotateDialog')
const totalCount = computed(() => props.bindingCount + props.outOfScopeCount)

const groupCount = computed(() => isKey.value ? totalCount.value : props.bindingCount)

// 範圍外影響確認：台數與清單取自伺服器，勾選知情後才以確認識別送出
const flow = useCredentialImpactFlow(() => props.credentialId, 'rotate')
const { visible: impactVisible, impact, working: impactWorking, epoch: impactEpoch } = flow
const form = reactive({
  mode: 'group',
  password_length: PASSWORD_LENGTH_DEFAULT,
  include_symbol: true,
  exclude_ambiguous: true,
})

// 每次開啟都回到預設：上一次選過「每台各自隨機」而沒送出時，下一次開啟不該
// 還停在那個會解除共用的選項上
watch(() => props.modelValue, (open) => {
  if (!open) return
  form.mode = 'group'
  form.password_length = PASSWORD_LENGTH_DEFAULT
  form.include_symbol = true
  form.exclude_ambiguous = true
})

function close(visible = false) {
  if (visible !== true) flow.cancel()
  emit('update:modelValue', visible === true)
}

async function sendRotation(extra) {
  const res = await startCredentialRotation(props.credentialId, {
    mode: form.mode,
    policy: {
      length: form.password_length,
      include_symbol: form.include_symbol,
      exclude_ambiguous: form.exclude_ambiguous,
    },
    ...extra,
  }, { skipErrorToast: skipImpactConflictToast })
  close(false)
  ElMessage.success(t(`${copyPrefix.value}.accepted`))
  emit('submitted', res?.data || null)
}

async function submit() {
  submitting.value = true
  try {
    await flow.start(sendRotation)
  } catch (err) {
    console.error('[CredentialRotate] 發起改密失敗:', err)
  } finally {
    submitting.value = false
  }
}

async function confirmImpact() {
  try {
    await flow.confirm()
  } catch (err) {
    console.error('[CredentialRotate] 發起改密失敗:', err)
  }
}

defineExpose({ form, submit, confirmImpact, flow, PASSWORD_LENGTH_MIN, PASSWORD_LENGTH_MAX })
</script>

<style scoped>
.rotate-body {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-md);
}

.summary {
  margin: 0;
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-secondary);
  line-height: 1.6;
}

.mode-group {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-sm);
  width: 100%;
}

.mode-card {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
  padding: var(--ot-space-sm) var(--ot-space-md);
  border: 1px solid var(--ot-border);
  border-radius: var(--ot-radius-md);
  background: var(--ot-bg-surface);
  width: 100%;
}

.mode-card.selected {
  border-color: var(--ot-primary);
  background: var(--ot-primary-dim);
}

.mode-hint {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
  line-height: 1.6;
  white-space: normal;
}

.key-steps {
  padding: var(--ot-space-md);
  border: 1px solid var(--ot-border-subtle);
  border-radius: var(--ot-radius-md);
  background: var(--ot-bg-surface);
  font-size: var(--ot-font-size-sm);
  line-height: 1.6;
}

.key-steps ol {
  margin: var(--ot-space-xs) 0 0;
  padding-inline-start: 1.5em;
  color: var(--ot-text-secondary);
}

.length-row,
.char-row {
  display: flex;
  align-items: center;
  gap: var(--ot-space-md);
  flex-wrap: wrap;
}

.hint {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-disabled);
}
</style>
