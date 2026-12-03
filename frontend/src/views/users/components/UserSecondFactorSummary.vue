<template>
  <!-- 使用者詳情的唯讀兩步驟驗證一覽：驗證器 App 是否啟用、
       登錄了幾把 passkey，以及逐把清單（不顯示操作欄）。管理端只能檢視；passkey 只能由本人
       登錄、改名與刪除。 -->
  <section
    class="sf-summary"
    data-test="second-factor-summary"
  >
    <div class="sf-summary__head">
      <h3>{{ t('passkey.admin.summaryTitle') }}</h3>
      <span class="sf-summary__note">{{ t('passkey.admin.summaryNote') }}</span>
    </div>
    <div class="sf-summary__line">
      <span class="sf-summary__item">
        {{ t('passkey.profile.totpTitle') }}
        <el-tag
          :type="totpOn ? 'success' : 'info'"
          size="small"
          data-test="second-factor-totp"
        >
          {{ totpOn ? t('passkey.profile.on') : t('passkey.profile.off') }}
        </el-tag>
      </span>
      <span
        v-if="count !== null"
        class="sf-summary__item"
        data-test="second-factor-passkeys"
      >{{ t('passkey.profile.partPasskeys', { n: count }) }}</span>
    </div>
    <PasskeyList
      v-if="passkeys && passkeys.length"
      :passkeys="passkeys"
      :show-actions="false"
      data-test="second-factor-passkey-list"
    />
  </section>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import PasskeyList from '@/components/passkey/PasskeyList.vue'

/**
 * 唯讀一覽只用使用者詳情回應本身的欄位：totp_enabled、passkey_count，以及 passkeys
 * （每項 id、name、created_at、last_used_at、usable_now）。回應沒有 passkeys（查詢失敗或
 * 舊後端）時只顯示把數，不列清單。
 */
const props = defineProps({
  user: { type: Object, required: true },
})
const { t } = useI18n()

const totpOn = computed(() => props.user?.totp_enabled === true)
// 逐把清單；不是陣列（欄位缺席）時為 null，退回只顯示把數
const passkeys = computed(() => (Array.isArray(props.user?.passkeys) ? props.user.passkeys : null))
// 欄位缺席（舊後端）時不顯示數量，而不是顯示 0 把
const count = computed(() => {
  const n = Number(props.user?.passkey_count)
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null
})
</script>

<style scoped>
.sf-summary {
  display: flex;
  flex-direction: column;
  gap: var(--ot-space-xs);
  margin: var(--ot-space-lg) 0 var(--ot-space-md);
}

.sf-summary__head {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: var(--ot-space-sm);
}

.sf-summary__head h3 {
  margin: 0;
  font-size: var(--ot-font-size-md);
  color: var(--ot-text-primary);
}

.sf-summary__note {
  font-size: var(--ot-font-size-xs);
  color: var(--ot-text-secondary);
}

.sf-summary__line {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--ot-space-lg);
  font-size: var(--ot-font-size-sm);
  color: var(--ot-text-primary);
}

.sf-summary__item {
  display: inline-flex;
  align-items: center;
  gap: var(--ot-space-xs);
  white-space: nowrap;
}
</style>
