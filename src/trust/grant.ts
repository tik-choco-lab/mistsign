import { isEd25519DidKey } from '../didKey.js'
import { MistsignError } from '../errors.js'
import { isObject } from '../json.js'
import type { JsonInput } from '../json.js'
import { formatTime, MS } from '../time.js'
import type { Instant } from '../time.js'
import { ascending, hasFields, isHex, isMillis, isSignature, need, readRecord, Rejection, verifyRecord } from './record.js'
import { DAY, StateStore } from './state.js'

export type GrantPurpose = 'chat' | 'profile' | 'ai' | 'escrow' | 'tunnel' | 'file-sign' | 'agreement'
/** A signed permission for one purpose (protocol docs/plans/auth/grant.md). Replaces DelegationV1. */
export type GrantV1 = {
  t: 'mist-grant'
  v: 1
  id: string
  /** did:key of the issuer; the person, for `rel: "device"`. */
  iss: string
  /** did:key of the holder. */
  aud: string
  rel: 'device' | 'guest'
  use: GrantPurpose
  act: string[]
  res: string
  /** Unix epoch milliseconds. */
  nbf: number
  exp: number
  par: GrantV1 | null
  /** DIDs of the only verifiers that may accept this grant. */
  to?: string[]
  lim?: { period: 'day' | 'month' | 'total'; max_requests?: number; max_output_chars?: number; max_stored_bytes?: number }
  /** Ed25519 signature by `iss` over `mist-grant/v1\n` and the canonical grant without `sig`. */
  sig: string
}

/** Bytes, as received or, inside a signed document, of its canonical JSON. */
export const GRANT_LIMIT = 8192
const purposes: Record<GrantPurpose, { act: string[]; guest: boolean; lifetime: number }> = {
  chat: { act: ['post'], guest: false, lifetime: 14 * DAY },
  profile: { act: ['publish'], guest: false, lifetime: 14 * DAY },
  ai: { act: ['infer'], guest: true, lifetime: 14 * DAY },
  escrow: { act: ['read', 'write'], guest: true, lifetime: 14 * DAY },
  tunnel: { act: ['connect', 'stdio'], guest: true, lifetime: DAY },
  'file-sign': { act: ['sign'], guest: false, lifetime: 14 * DAY },
  agreement: { act: ['accept'], guest: false, lifetime: DAY },
}
const limits = ['max_requests', 'max_output_chars', 'max_stored_bytes'] as const

function isResource(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 512) return false
  if (value === '*') return true
  const segments = value.split('/')
  return segments.length <= 8 && segments.every((segment, i) => {
    if (segment === '*') return i === segments.length - 1
    if (!/^(?:[A-Za-z0-9._~:-]|%[0-9A-F]{2})+$/.test(segment)) return false
    // A character that needs no escape must not be escaped: each name has one spelling.
    if (/%(?:2D|2E|3A|5F|7E|3[0-9]|[46][1-9A-F]|[57][0-9A])/.test(segment)) return false
    try { decodeURIComponent(segment); return true } catch { return false }
  })
}
const contains = (parent: string, child: string) => parent === '*' || parent === child ||
  parent.endsWith('/*') && child.startsWith(parent.slice(0, -1))
const isSet = (value: unknown, valid: (item: unknown) => boolean): value is string[] => Array.isArray(value) &&
  value.length >= 1 && value.length <= 8 && value.every(valid) && ascending(value as string[], item => item)
const isLimit = (value: unknown) => hasFields(value, 'period', limits.join(' ')) &&
  (value.period === 'day' || value.period === 'month' || value.period === 'total') && Object.keys(value).length > 1 &&
  limits.every(key => !Object.hasOwn(value, key) || isMillis(value[key]))

/** The presented grant first, then its parents. */
function readChain(input: unknown): GrantV1[] {
  let node: unknown = readRecord(input, GRANT_LIMIT)
  const chain: GrantV1[] = []
  do {
    need(chain.length < 3, 'depth')
    need(hasFields(node, 't v id iss aud rel use act res nbf exp par sig', 'to lim'), 'schema')
    const { iss, aud, rel, use, act, nbf, exp, par } = node
    need(node.t === 'mist-grant' && node.v === 1 && isHex(node.id, 32) && isEd25519DidKey(iss) && isEd25519DidKey(aud) &&
      iss !== aud && (rel === 'device' || rel === 'guest') && typeof use === 'string' &&
      isSet(act, item => typeof item === 'string') && isResource(node.res) && isMillis(nbf) && isMillis(exp) && nbf < exp &&
      (par === null || isObject(par)) && isSignature(node.sig) && (!('to' in node) || isSet(node.to, isEd25519DidKey)) &&
      (!('lim' in node) || isLimit(node.lim)), 'schema')
    need(Object.hasOwn(purposes, use), 'unknown-purpose')
    const purpose = purposes[use as GrantPurpose]
    need(act.every(item => purpose.act.includes(item)), 'unknown-action')
    need(rel === 'guest' ? purpose.guest : !isObject(par) || par.rel !== 'device', 'rel')
    need(exp - nbf <= purpose.lifetime, 'lifetime')
    chain.push(node as unknown as GrantV1)
    node = par
  } while (node !== null)
  return chain
}

function attenuates(child: GrantV1, parent: GrantV1): boolean {
  return child.iss === parent.aud && child.use === parent.use && child.act.every(a => parent.act.includes(a)) &&
    contains(parent.res, child.res) && child.nbf >= parent.nbf && child.exp <= parent.exp &&
    (!parent.to || !!child.to && child.to.every(did => parent.to!.includes(did))) &&
    (!parent.lim || child.lim?.period === parent.lim.period &&
      limits.every(key => parent.lim![key] === undefined || (child.lim![key] ?? Infinity) <= parent.lim![key]!))
}

export interface GrantRequest {
  /** Milliseconds at which the grant is judged. */
  at: number
  /** Whether `at` comes from a verified timestamp rather than the signer's claim. */
  timeProven: boolean
  /** DID that made the signature. */
  holder: string
  /** DID of the verifier, matched against `to`. */
  verifier?: string
  use: string
  act: string
  res: string
  trustedRoots?: readonly string[]
}

function isRevoked(link: GrantV1, issuers: readonly GrantV1[], request: GrantRequest, states: StateStore): boolean {
  let first = Infinity
  for (const { iss } of issuers) {
    const root = states.get(iss)
    if (!root) continue
    if (root.overflow) return true
    first = Math.min(first, root.devices.get(link.aud) ?? Infinity, root.grants.get(link.id) ?? Infinity,
      states.retiredAt(iss) ?? Infinity)
  }
  // Only a proven time shows that a document was signed before the revocation.
  const document = link.use === 'file-sign' || link.use === 'agreement'
  return first !== Infinity && !(document && request.timeProven && request.at < first)
}

/** Apply every check in the protocol's order. Throws `Rejection`. */
export async function checkGrant(input: unknown, request: GrantRequest, states: StateStore) {
  const chain = readChain(input)
  const { at, holder, use, act, res, verifier } = request
  for (const [i, link] of chain.entries()) {
    const parent = chain.at(i + 1)
    need(link.nbf - 120_000 <= at && at < link.exp, 'time')
    need(link.aud === (i ? chain[i - 1].iss : holder), 'audience')
    need(link.use === use, 'purpose')
    need(link.act.includes(act), 'action')
    need(contains(link.res, res), 'resource')
    need(!link.to || verifier !== undefined && link.to.includes(verifier), 'verifier')
    need(!isRevoked(link, chain.slice(i), request, states), 'revoked')
    need(!parent || attenuates(link, parent), 'attenuation')
    need(await verifyRecord('mist-grant/v1', link.iss, link), 'signature')
  }
  const authority = chain[chain.length - 1].iss
  // A guest acts as itself; a device acts as its issuer.
  const guest = chain.find(link => link.rel === 'guest')
  need(!guest || request.trustedRoots?.includes(authority), 'untrusted-root')
  const fresh = use === 'tunnel' || use === 'agreement'
  if (fresh || use === 'file-sign') {
    const devices = chain.filter(link => link.rel === 'device').reverse()
    for (const issuer of new Set([authority, ...devices.map(link => link.iss)])) {
      const record = states.recordAt(issuer, at)
      need(!fresh || record, 'state-unavailable')
      need(!states.get(issuer)?.conflict, 'state-conflict')
      if (!fresh || !record) continue
      need(record.ts >= at - DAY, 'state-stale')
      need(devices.every(link => link.iss !== issuer || record.devices.some(d => d.did === link.aud)), 'device-unlisted')
    }
  }
  return { holder, person: guest ? guest.aud : authority, authority }
}

/** Parse a grant (up to 8 KiB) and check its form only; this does not establish trust. Throws `invalid-grant`. */
export function parseGrant(input: JsonInput | GrantV1): GrantV1 {
  try { return readChain(input)[0] } catch (cause) { throw new MistsignError('invalid-grant', { cause }) }
}

/**
 * The claimed fields are reported even when `valid` is false, so check `valid` first. They are absent
 * when the grant is malformed. Same fields as `mistsign verify --json`.
 */
export interface ResultGrant {
  valid: boolean
  /** Which check failed, in the protocol's terms (`purpose`, `time`, `revoked`, `state-unavailable`, ...) or `limit`. */
  reason?: string
  /** The person who issued the grant. */
  iss?: string
  use?: GrantPurpose
  /** RFC 3339, as the other times of a result. */
  nbf?: string
  exp?: string
}
export interface DocumentGrantRequest {
  use: 'file-sign' | 'agreement'
  res: string
  at: Instant
  timeProven: boolean
  holder: string
  verifier?: string
  /** Digest of the state record that the document itself signs. */
  stateDigest?: string
}

// Milliseconds outside the range of Date have no RFC 3339 form.
const claimedTime = (ms: number) => ms <= 8.64e15 ? formatTime(BigInt(ms) * MS) : undefined

/** Judge a grant embedded in a signature or decision: one device grant issued directly by the person. */
export async function evaluateGrant(value: unknown, request: DocumentGrantRequest, states: StateStore): Promise<ResultGrant> {
  const { use, res, holder, timeProven, verifier, stateDigest } = request
  const result: ResultGrant = { valid: false }
  try {
    need(isObject(value), 'schema')
    const [grant, parent] = readChain(value)
    Object.assign(result, { iss: grant.iss, use: grant.use })
    const nbf = claimedTime(grant.nbf), exp = claimedTime(grant.exp)
    if (nbf !== undefined) result.nbf = nbf
    if (exp !== undefined) result.exp = exp
    const at = Number(request.at / MS)
    await checkGrant(value, { at, timeProven, holder, verifier, use, res, act: use === 'file-sign' ? 'sign' : 'accept' }, states)
    // Usage cannot be counted across everyone who verifies a document.
    need(!grant.lim, 'limit')
    need(!parent, 'rel')
    if (stateDigest !== undefined) states.checkSigned(grant.iss, stateDigest, holder, at)
    result.valid = true
  } catch (err) {
    if (!(err instanceof Rejection)) throw err
    result.reason = err.reason
  }
  return result
}
