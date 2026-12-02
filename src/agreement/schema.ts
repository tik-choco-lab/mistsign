import { hex, utf8 } from '../bytes.js'
import { isEd25519DidKey } from '../didKey.js'
import { canonicalJson } from '../json.js'
import type { JsonObject, JsonValue } from '../json.js'
import { Sha256 } from '../sha256.js'
import { parseTime } from '../time.js'
import { AgreementError, check } from './errors.js'
import { BUNDLE, DECISION, PROPOSAL } from './types.js'

export function digest(bytes: Uint8Array): string {
  const h = new Sha256()
  h.update(bytes)
  return hex(h.digest())
}
export const contentId = (obj: object) => 'sha256:' + digest(utf8.encode(canonicalJson(obj)))
export const label = (v: unknown): v is string => typeof v === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(v)
export const digestHex = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)
export const id = (v: unknown): v is string => typeof v === 'string' && /^sha256:[0-9a-f]{64}$/.test(v)
export const mediaType = (v: unknown) => typeof v === 'string' &&
  /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/.test(v)
const dns = (s: string) => /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(s)
export function namespaced(v: unknown): boolean {
  if (typeof v !== 'string') return false
  const parts = v.split(':')
  return parts.length === 2 && parts[0].length <= 255 && (parts[0] === 'mistsign' || dns(parts[0])) && label(parts[1])
}
export function object(v: unknown): asserts v is JsonObject {
  check(v !== null && typeof v === 'object' && !Array.isArray(v))
}
export function fields(v: unknown, required: string, optional = ''): asserts v is JsonObject {
  object(v)
  const keys = required.split(' ').filter(Boolean)
  const allowed = new Set([...keys, ...optional.split(' ').filter(Boolean)])
  check(keys.every(k => Object.hasOwn(v, k)) && Object.keys(v).every(k => allowed.has(k)))
}
export function header(obj: JsonObject, expected: string) {
  check(typeof obj.type === 'string')
  if (obj.type !== expected) {
    throw new AgreementError([PROPOSAL, DECISION, BUNDLE, 'tc-sign:signature', 'tc-sign:revocation'].includes(obj.type)
      ? 'invalid-format' : 'unsupported-type')
  }
  check(typeof obj.v === 'number')
  check(obj.v === 1, 'unsupported-version')
}
export function array(v: unknown, limit: number): asserts v is JsonValue[] {
  check(Array.isArray(v))
  check(v.length <= limit, 'resource-limit')
}
export function did(v: unknown): asserts v is string { check(isEd25519DidKey(v), 'invalid-did') }
export function timestamp(v: unknown): bigint {
  check(typeof v === 'string' && !v.startsWith('0000') &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(v), 'invalid-time')
  try { return parseTime(v) } catch { throw new AgreementError('invalid-time') }
}
export function base64(v: unknown, maxBytes?: number): Uint8Array {
  check(typeof v === 'string')
  if (maxBytes !== undefined) check(v.length <= Math.ceil(maxBytes / 3) * 4, 'resource-limit')
  let binary: string
  try { binary = atob(v) } catch { throw new AgreementError('invalid-format') }
  check(btoa(binary) === v)
  if (maxBytes !== undefined) check(binary.length <= maxBytes, 'resource-limit')
  return Uint8Array.from(binary, c => c.charCodeAt(0))
}
export function extensions(obj: JsonObject) {
  if ('extensions' in obj) {
    object(obj.extensions)
    for (const [key, ext] of Object.entries(obj.extensions)) {
      const dot = key.lastIndexOf('.')
      const prefix = key.slice(0, dot)
      check(key.length <= 255 && dot > 0 && (prefix === 'mistsign' || dns(prefix)) && label(key.slice(dot + 1)))
      fields(ext, 'v data')
      check(typeof ext.v === 'number' && ext.v >= 1)
    }
  }
  if ('criticalExtensions' in obj) {
    const keys = obj.criticalExtensions
    const ext = obj.extensions
    check(Array.isArray(keys) && keys.every(k => typeof k === 'string' && ext && typeof ext === 'object' && Object.hasOwn(ext, k)))
    check(keys.length === new Set(keys).size)
    check(!keys.length, 'unsupported-critical-extension')
  }
}
