import { describe, it, expect } from 'vitest'
import { checkSourceAddress, parseSourceAddresses } from '@/utils/sourceAddressPreview'

const normalized = (raw) => parseSourceAddresses(raw).items.map((i) => i.value).join(',')
const addrs = (n) => Array.from({ length: n }, (_, i) => `10.0.0.${i + 1}`).join(',')

describe('來源位址逐項檢查：與後端同一組輸入', () => {
  it.each([
    ['', ''],
    [' , , ', ''],
    ['192.0.2.10', '192.0.2.10'],
    ['10.20.0.0/16', '10.20.0.0/16'],
    ['2001:DB8:0:0:0:0:0:1', '2001:db8::1'],
    ['2001:db8:ab00::/40', '2001:db8:ab00::/40'],
    ['198.51.100.7/32,2001:db8::5/128', '198.51.100.7,2001:db8::5'],
    ['  192.0.2.10 ,, 10.0.0.0/8 ,', '192.0.2.10,10.0.0.0/8'],
    ['10.0.0.0/8,192.0.2.1,10.0.0.0/8,192.0.2.1/32', '10.0.0.0/8,192.0.2.1'],
    [addrs(16), addrs(16)],
    ['::ffff:192.0.2.10', '192.0.2.10'],
    ['::FFFF:C000:20A', '192.0.2.10'],
    ['::ffff:10.0.0.0/104', '10.0.0.0/8'],
    ['::ffff:192.0.2.10/128', '192.0.2.10'],
    ['10.0.0.0/8,::ffff:10.0.0.0/104,192.0.2.1,::ffff:192.0.2.1', '10.0.0.0/8,192.0.2.1'],
    ['::1', '::1'],
    ['fe80::/10', 'fe80::/10'],
  ])('接受 %s', (raw, want) => {
    const { rejected } = parseSourceAddresses(raw)
    expect(rejected).toBe(false)
    expect(normalized(raw)).toBe(want)
  })

  it.each([
    ['bastion.example.com', 'hostName'],
    ['bad-host', 'hostName'],
    ['10.0.0.*', 'wildcard'],
    ['*', 'wildcard'],
    ['!10.0.0.0/8', 'invalid'],
    ['10.0.0.1/24', 'hostBits'],
    ['2001:db8::1/64', 'hostBits'],
    ['0.0.0.0/0', 'prefixZero'],
    ['::/0', 'prefixZero'],
    ['10.0.0.0/33', 'invalid'],
    ['fe80::1%eth0', 'invalid'],
    ['::ffff:192.0.2.10%eth0', 'invalid'],
    ['fe80::%eth0/64', 'invalid'],
    ['::ffff:0.0.0.0/95', 'invalid'],
    ['::ffff:10.0.0.0/80', 'invalid'],
    ['::ffff:0.0.0.0/96', 'prefixZero'],
    ['::ffff:10.0.0.1/104', 'hostBits'],
    ['010.0.0.1', 'invalid'],
    ['10.0.0.1 10.0.0.2', 'invalid'],
    ['"10.0.0.1"', 'invalid'],
  ])('拒絕 %s：%s', (raw, problem) => {
    const { items, rejected } = parseSourceAddresses(raw)
    expect(rejected).toBe(true)
    expect(items[0].problem).toBe(problem)
  })

  it('主機位元不為零時指出正確的網段', () => {
    expect(checkSourceAddress('10.20.1.5/16').params).toEqual({ p: 16, canonical: '10.20.0.0/16' })
    expect(checkSourceAddress('2001:db8::1/64').params).toEqual({ p: 64, canonical: '2001:db8::/64' })
  })

  it('萬用字元依已寫出的段落給網段範例', () => {
    expect(checkSourceAddress('10.20.*').params.example).toBe('10.20.0.0/16')
    expect(checkSourceAddress('*').params.example).toBe('10.0.0.0/24')
  })

  it('第 17 項標超過上限，其餘照列', () => {
    const { items, rejected } = parseSourceAddresses(addrs(17))
    expect(rejected).toBe(true)
    expect(items.map((i) => i.problem).filter(Boolean)).toEqual(['overLimit'])
    expect(items[16].problem).toBe('overLimit')
  })
})
