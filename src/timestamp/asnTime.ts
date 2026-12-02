import { parseTime } from '../time.js'
import { check } from './der.js'
import type { Der } from './der.js'

export function asnTime(value: Der, tst = false): bigint {
  let s = new TextDecoder('utf-8', { fatal: true }).decode(value.body)
  if (value.tag === 23 && !tst) {
    s = (Number(s.slice(0, 2)) >= 50 ? '19' : '20') + s
  } else {
    check(value.tag === 24)
  }
  const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?(\.\d+)?(Z|[+-]\d{4})$/.exec(s)
  check(m && (!tst || (m[6] && m[8] === 'Z')) && (value.tag === 23 || m[6]))
  if (value.tag === 23) check(!m[7])
  const zone = m[8] === 'Z' ? 'Z' : m[8].slice(0, 3) + ':' + m[8].slice(3)
  return parseTime(m[1] + '-' + m[2] + '-' + m[3] + 'T' + m[4] + ':' + m[5] + ':' + (m[6] ?? '00') + (m[7] ?? '') + zone)
}
