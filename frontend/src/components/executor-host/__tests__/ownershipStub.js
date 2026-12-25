// 歸屬欄的替身：只模擬對外的狀態回報，供不測歸屬本身的測試使用。
import { defineComponent, h } from 'vue'

export const GLOBAL_OWNER = { loading: false, failed: false, none: false, ready: true, allowGlobal: true, scoped: false, nodePath: '' }
export function ownershipStub(states) {
  return defineComponent({
    name: 'CredentialOwnershipSelect',
    props: {
      modelValue: { type: Object, default: null },
      purpose: { type: String, default: '' },
      nodeOnly: { type: Boolean, default: false },
      active: { type: Boolean, default: false },
      disabled: { type: Boolean, default: false },
    },
    emits: ['state', 'update:modelValue'],
    mounted() { this.$emit('state', states.current) },
    render() { return h('div', { 'data-test': 'owner-stub', 'data-purpose': this.purpose }) },
  })
}
