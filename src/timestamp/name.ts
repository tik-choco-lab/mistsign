import { hex, utf8 } from '../bytes.js'
import { check, fields, oid } from './der.js'
import type { Der } from './der.js'

const labels = new Map(Object.entries({
  '2.5.4.5': 'SERIALNUMBER', '2.5.4.3': 'CN', '2.5.4.11': 'OU', '2.5.4.10': 'O',
  '2.5.4.17': 'POSTALCODE', '2.5.4.9': 'STREET', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.6': 'C',
}))
const printable = /^[a-zA-Z0-9 '()+,./:=?-]*$/

function directoryString(value: Der): string {
  const bytes = value.body
  if (value.tag === 30) {
    check(bytes.length % 2 === 0)
    return new TextDecoder('utf-16be', { ignoreBOM: true }).decode(bytes).replace(/\0$/, '')
  }
  check([12, 18, 19, 20, 22].includes(value.tag))
  const s = new TextDecoder('utf-8', { fatal: value.tag !== 20, ignoreBOM: true }).decode(bytes)
  if (value.tag === 18) check(/^[0-9 ]*$/.test(s))
  if (value.tag === 19) check(printable.test(s.replace(/[*&]/g, '')))
  if (value.tag === 22) check(bytes.every(b => b < 128))
  return s
}

// pkix.Name.String re-marshals unknown string attributes as PrintableString
// or UTF8String, even if the certificate encoded them as an IA5String.
function derString(s: string): string {
  const bytes = utf8.encode(s)
  const length = []
  for (let n = bytes.length; n > 0; n = Math.floor(n / 256)) length.unshift(n % 256)
  const header = [printable.test(s) ? 19 : 12, ...(bytes.length < 128 ? [bytes.length] : [128 + length.length, ...length])]
  return hex(Uint8Array.from(header)) + hex(bytes)
}

export function subjectName(value: Der): string {
  const named = new Map<string, string[]>()
  const unknown = []
  for (const rdn of fields(value)) {
    for (const attr of fields(rdn, 0x31)) {
      const [type, val] = fields(attr, 0x30, 2, 2)
      const id = oid(type), label = labels.get(id), s = directoryString(val)
      if (!label) {
        unknown.push(id + '=#' + derString(s))
        continue
      }
      const escaped = s.replace(/[,+"\\<>;]|^#|^ | $/g, '\\$&')
      const items = named.get(label) ?? []
      if (label === 'CN' || label === 'SERIALNUMBER') items.length = 0
      if (s || (label !== 'CN' && label !== 'SERIALNUMBER')) items.push(label + '=' + escaped)
      named.set(label, items)
    }
  }
  return [...Array.from(labels.values(), l => named.get(l)?.join('+')).filter(Boolean), ...unknown.reverse()].join(',')
}
