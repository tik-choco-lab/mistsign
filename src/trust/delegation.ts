import { isEd25519DidKey } from '../didKey.js'
import { MistsignError } from '../errors.js'
import { canonicalJson, decodeText, isObject, parseStrictJson } from '../json.js'
import type { JsonInput } from '../json.js'
import { utf8 } from '../bytes.js'
import { CLOCK_SKEW, MAX_DELEGATION_DURATION, nowInstant, parseTime } from '../time.js'
import type { Instant, TimeInput } from '../time.js'
import { verifyEd25519 } from '../wire.js'
import type { DelegationV1 } from '@tik-choco/mistseed/identity/core'

export type { DelegationV1 } from '@tik-choco/mistseed/identity/core'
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
