import { isEd25519DidKey } from '../didKey.js'
import { MistsignError } from '../errors.js'
import { canonicalJson, decodeText, isObject, parseStrictJson } from '../json.js'
import type { JsonInput } from '../json.js'
import { utf8 } from '../bytes.js'
import { CLOCK_SKEW, MAX_DELEGATION_DURATION, nowInstant, parseTime } from '../time.js'
import type { Instant, TimeInput } from '../time.js'
import { verifyEd25519 } from '../wire.js'

/**
 * Root-signed delegation to a leaf key. Structurally identical to `DelegationV1`
 * in `@tik-choco/mistseed/identity/core`; mistsign defines it here so it works
 * without mistseed installed (src/mistseed-compat.test.ts keeps them in sync).
 * A type alias, not an interface, so it stays assignable to JSON index signatures.
 */
export type DelegationV1 = {
  v: 1
  /** did:key of the root identity (the permanent, cross-origin person id). */
  root: string
  /** did:key of the delegate (typically an origin-local browser identity). */
  leaf: string
  /** RFC 3339 UTC, millisecond precision, `Z` suffix. */
  iat: string
  exp: string
  /** Ed25519 signature by `root` over the canonical delegation without `sig`, base64url (no padding). */
  sig: string
}
export interface DelegationOptions { now?: TimeInput; leaf?: string }

/** Keep only the six DelegationV1 fields; unknown fields are not root-signed. */
export function delegationFields(value: unknown): DelegationV1 {
  if (!isObject(value) || value.v !== 1 ||
      typeof value.root !== 'string' || typeof value.leaf !== 'string' ||
      typeof value.iat !== 'string' || typeof value.exp !== 'string' || typeof value.sig !== 'string') {
    throw new MistsignError('invalid-delegation')
  }
  return { v: 1, root: value.root, leaf: value.leaf, iat: value.iat, exp: value.exp, sig: value.sig }
}

/** Parse a standalone delegation (up to 64 KiB); does not establish trust. */
export function parseDelegation(input: JsonInput): DelegationV1 {
  return delegationFields(parseStrictJson(decodeText(input, 64 * 1024)))
}

export async function verifyDelegationAt(value: unknown, at: Instant, expectedLeaf = ''): Promise<boolean> {
  try {
    const { sig, ...unsigned } = delegationFields(value)
    const { root, leaf, iat, exp } = unsigned
    if (!isEd25519DidKey(root) || !isEd25519DidKey(leaf) || root === leaf || (expectedLeaf !== '' && leaf !== expectedLeaf)) {
      return false
    }
    const start = parseTime(iat), end = parseTime(exp)
    if (start >= end || end - start > MAX_DELEGATION_DURATION ||
        at < start - CLOCK_SKEW || at > end + CLOCK_SKEW) return false
    return verifyEd25519(root, utf8.encode(canonicalJson(unsigned)), sig)
  } catch { return false }
}

/** Verify the delegation's root signature, attribution and validity period. */
export async function verifyDelegation(value: unknown, options: DelegationOptions = {}): Promise<boolean> {
  return verifyDelegationAt(value, nowInstant(options.now), options.leaf)
}
