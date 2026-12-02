import { isEd25519DidKey } from '../didKey.js'
import { MistsignError } from '../errors.js'
import { isObject, parseStrictJson } from '../json.js'
import type { JsonInput } from '../json.js'
import { CLOCK_SKEW, formatTime, parseTime } from '../time.js'
import { verifyWire } from '../wire.js'

export interface RevocationEntry {
  leaf: string
  revokedAt: string
  reason?: string
}
/** A successfully parsed and cryptographically verified revocation document. */
export interface RevocationDocument {
  issuer: string
  issuedAt: string
  revoked: RevocationEntry[]
}
export interface RevocationNotice {
  issuer: string
  revokedAt: string
  reason?: string
}
export interface RevocationResult extends RevocationNotice {
  beforeRevocation: boolean
}
export interface RevocationEvaluation {
  revocation?: RevocationResult
  revocationNotices: RevocationNotice[]
}

function revocationTime(value: unknown): bigint {
  const at = parseTime(value)
  if (formatTime(at) !== value) throw new MistsignError('invalid-revocation')
  return at
}

/** Validate all fields and the issuer signature, including unknown wire fields. */
export async function parseRevocation(input: JsonInput): Promise<RevocationDocument> {
  try {
    const wire = parseStrictJson(input, 'signature')
    if (!isObject(wire) || wire.type !== 'tc-sign:revocation' || wire.v !== 1 ||
        !isEd25519DidKey(wire.fromId) || !await verifyWire(wire)) throw new MistsignError('invalid-revocation')
    const issuer = wire.fromId
    const issuedAt = revocationTime(wire.issuedAt)
    if (!Array.isArray(wire.revoked) || wire.revoked.length < 1 || wire.revoked.length > 10000) {
      throw new MistsignError('invalid-revocation')
    }
    const seen = new Set<string>()
    const revoked: RevocationEntry[] = []
    for (const item of wire.revoked) {
      if (!isObject(item) || !isEd25519DidKey(item.leaf) || item.leaf === issuer || seen.has(item.leaf)) {
        throw new MistsignError('invalid-revocation')
      }
      seen.add(item.leaf)
      const at = revocationTime(item.revokedAt)
      if (at > issuedAt + CLOCK_SKEW) throw new MistsignError('invalid-revocation')
      const entry: RevocationEntry = { leaf: item.leaf, revokedAt: formatTime(at) }
      if (Object.hasOwn(item, 'reason')) {
        if (typeof item.reason !== 'string' || [...item.reason].length > 1000) throw new MistsignError('invalid-revocation')
        entry.reason = item.reason
      }
      revoked.push(entry)
    }
    return { issuer, issuedAt: formatTime(issuedAt), revoked }
  } catch (cause) {
    throw new MistsignError('invalid-revocation', { cause })
  }
}

export async function verifyRevocation(input: JsonInput): Promise<boolean> {
  try { await parseRevocation(input); return true } catch { return false }
}

/**
 * Apply the earliest revocation from the claimed root (even for an invalid
 * delegation). Other issuers produce notices only. Phase 1 cannot establish
 * a trusted time before revocation, so beforeRevocation is always false.
 */
export function evaluateRevocations(documents: readonly RevocationDocument[], root: string, leaf: string): RevocationEvaluation {
  const result: RevocationEvaluation = { revocationNotices: [] }
  for (const doc of documents) {
    const item = doc.revoked.find(entry => entry.leaf === leaf)
    if (!item) continue
    const notice: RevocationNotice = { issuer: doc.issuer, revokedAt: item.revokedAt }
    if (item.reason !== undefined) notice.reason = item.reason
    if (doc.issuer !== root) result.revocationNotices.push(notice)
    else if (!result.revocation || parseTime(item.revokedAt) < parseTime(result.revocation.revokedAt)) {
      result.revocation = { ...notice, beforeRevocation: false }
    }
  }
  return result
}
