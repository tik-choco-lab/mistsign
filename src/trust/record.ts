import { AgreementError } from '../agreement/errors.js'
import { readDocument } from '../agreement/strict.js'
import { decodeEd25519Signature, utf8 } from '../bytes.js'
import { canonicalJson, isObject } from '../json.js'
import { MistsignError } from '../errors.js'
import { verifyEd25519 } from '../wire.js'

/** A Grant or state record that failed one check. `reason` is the name used by the protocol's vectors. */
export class Rejection extends Error {
  constructor(readonly reason: string) {
    super(reason)
    this.name = 'Rejection'
  }
}
export function need(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new Rejection(reason)
}

const reasons: Record<string, string> = { 'document-too-large': 'size', 'resource-limit': 'depth', 'invalid-format': 'schema' }
/** Read raw JSON, or snapshot a parsed value, without accepting duplicate keys or lossy numbers. */
export function readRecord(input: unknown, limit: number): Record<string, unknown> {
  try { return readDocument(input, limit) } catch (err) {
    if (err instanceof AgreementError || err instanceof MistsignError) throw new Rejection(reasons[err.code] ?? err.code)
    throw err
  }
}

/** Exact field set: ignoring an unknown restriction would grant more than the issuer meant. */
export function hasFields(value: unknown, required: string, optional = ''): value is Record<string, unknown> {
  if (!isObject(value)) return false
  const keys = required.split(' ')
  const allowed = [...keys, ...optional.split(' ')]
  return keys.every(key => Object.hasOwn(value, key)) && Object.keys(value).every(key => allowed.includes(key))
}
export const isMillis = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
export const isHex = (v: unknown, length: number): v is string =>
  typeof v === 'string' && v.length === length && !/[^0-9a-f]/.test(v)
export const isSignature = (v: unknown): v is string => decodeEd25519Signature(v) !== undefined
export const ascending = <T>(items: readonly T[], key: (item: T) => string): boolean =>
  items.every((item, i) => i === 0 || key(items[i - 1]) < key(item))

/** The domain line keeps these signatures from being reused as any other document. */
export async function verifyRecord(domain: string, issuer: string, record: object): Promise<boolean> {
  const { sig, ...body } = record as Record<string, unknown>
  return verifyEd25519(issuer, utf8.encode(domain + '\n' + canonicalJson(body)), sig)
}
