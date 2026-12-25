import { isEd25519DidKey } from '../didKey.js'
import type { JsonInput } from '../json.js'
import { formatTime, nowInstant } from '../time.js'
import { verifyTimestamp } from '../timestamp/index.js'
import { parseRoots } from '../timestamp/x509.js'
import { parseRevocation } from '../trust/revocation.js'
import { parseAllowedSigners } from '../trust/signers.js'
import { loadStates } from '../trust/state.js'
import type { StateStore, StateV1 } from '../trust/state.js'
import { AgreementError, check } from './errors.js'
import { parseProposal } from './proposal.js'
import { contentId, id, label, namespaced, timestamp } from './schema.js'
import type { AgreementOptions, Proposal } from './types.js'

const jsonInput = (v: unknown): v is JsonInput => typeof v === 'string' || v instanceof Uint8Array
const copy = (v: JsonInput): JsonInput => typeof v === 'string' ? v : new Uint8Array(v)
const plain = (v: unknown) => v !== null && typeof v === 'object' &&
  (Object.getPrototypeOf(v) === null || Object.getPrototypeOf(v) === Object.prototype)

/** Local inputs never come from the bundle. Snapshot policy before the first await. */
export function preparePolicy(options: AgreementOptions) {
  const opts = { ...options }
  const keys = ['now', 'expectedAgreementId', 'previousProposals', 'expectedParties', 'allowedPurposes', 'requireTimestamp', 'timestampVerifier',
    'tsaRoots', 'signers', 'revocations', 'states', 'verifier', 'directOnly', 'requireContent', 'contents']
  check(plain(options) && Object.keys(options).every(k => keys.includes(k)), 'invalid-policy')
  for (const v of [opts.requireTimestamp, opts.requireContent, opts.directOnly]) {
    check(v === undefined || typeof v === 'boolean', 'invalid-policy')
  }
  const nowMs = opts.now instanceof Date ? opts.now.getTime() : opts.now === undefined ? Date.now() : opts.now
  check(Number.isSafeInteger(nowMs), 'invalid-policy')
  let now: bigint
  try { now = nowInstant(nowMs); timestamp(formatTime(now)) } catch { throw new AgreementError('invalid-policy') }
  check(opts.expectedAgreementId === undefined || id(opts.expectedAgreementId), 'invalid-policy')
  if (opts.expectedParties !== undefined) {
    check(Array.isArray(opts.expectedParties) && opts.expectedParties.every(p => p && isEd25519DidKey(p.did) && label(p.role)), 'invalid-policy')
    opts.expectedParties = opts.expectedParties.map(({ did, role }) => ({ did, role }))
    check(new Set(opts.expectedParties.map(p => p.did)).size === opts.expectedParties.length, 'invalid-policy')
  }
  if (opts.allowedPurposes !== undefined) {
    check(Array.isArray(opts.allowedPurposes) && opts.allowedPurposes.every(namespaced), 'invalid-policy')
    opts.allowedPurposes = [...opts.allowedPurposes]
  }
  check(opts.timestampVerifier === undefined || opts.timestampVerifier === null || typeof opts.timestampVerifier === 'function', 'invalid-policy')
  if (opts.timestampVerifier === undefined) opts.timestampVerifier = verifyTimestamp
  check(opts.tsaRoots === undefined || Array.isArray(opts.tsaRoots) && opts.tsaRoots.every(jsonInput), 'invalid-policy')
  const roots = (opts.tsaRoots ?? []).map(copy)
  // Malformed locally configured anchors are an input error, not evidence
  // against an otherwise correctly signed decision.
  if (opts.timestampVerifier === verifyTimestamp) {
    try { parseRoots(roots) } catch { throw new AgreementError('invalid-policy') }
  }
  check(opts.signers === undefined || jsonInput(opts.signers), 'invalid-signers')
  const signers = opts.signers === undefined ? undefined : parseAllowedSigners(opts.signers)
  check(opts.revocations === undefined || Array.isArray(opts.revocations) && opts.revocations.every(jsonInput), 'invalid-policy')
  const revocations = (opts.revocations ?? []).map(copy)
  check(opts.states === undefined || Array.isArray(opts.states) && opts.states.every(s => jsonInput(s) || plain(s)), 'invalid-policy')
  const states = (opts.states ?? []).map(s => jsonInput(s) ? copy(s) : structuredClone(s))
  check(opts.verifier === undefined || isEd25519DidKey(opts.verifier), 'invalid-policy')
  check(opts.contents === undefined || plain(opts.contents), 'invalid-policy')
  const contents = new Map(Object.entries(opts.contents ?? {}))
  const previous = new Map<string, Proposal>()
  check(opts.previousProposals === undefined || plain(opts.previousProposals), 'invalid-policy')
  for (const [key, input] of Object.entries(opts.previousProposals ?? {})) {
    let doc: Proposal
    try { doc = parseProposal(input) } catch { throw new AgreementError('invalid-policy') }
    check(contentId(doc) === key, 'invalid-policy')
    previous.set(key, doc)
  }
  return { opts, now, nowMs, roots, signers, contents, revocations, states, previous }
}
export type Policy = ReturnType<typeof preparePolicy>

export function checkedHistory(proposal: Proposal, agreementId: string, previous: ReadonlyMap<string, Proposal>): boolean {
  const seen = new Set([agreementId])
  let id = proposal.supersedes
  while (id) {
    check(!seen.has(id), 'invalid-reference')
    seen.add(id)
    const parent = previous.get(id)
    if (!parent) return false
    id = parent.supersedes
  }
  return true
}

export async function localRevocations(policy: Policy) {
  const docs = []
  try {
    for (const input of policy.revocations) docs.push(await parseRevocation(input))
  } catch { throw new AgreementError('invalid-revocation', 'error') }
  return docs
}
export async function collectStates(policy: Policy, bundled: readonly StateV1[]) {
  const load = async (inputs: Parameters<typeof loadStates>[0], status: 'error' | 'invalid', store?: StateStore) => {
    try { return await loadStates(inputs, policy.nowMs, store) } catch { throw new AgreementError('invalid-state', status) }
  }
  return load(bundled, 'invalid', await load(policy.states, 'error'))
}
export function checkExpectations(proposal: Proposal, agreementId: string, p: Policy) {
  const { expectedAgreementId, expectedParties, allowedPurposes } = p.opts
  check(!expectedAgreementId || expectedAgreementId === agreementId, 'expect-mismatch')
  if (expectedParties) {
    const parties = new Map(proposal.parties.map(party => [party.did, party.role]))
    check(parties.size === expectedParties.length && expectedParties.every(party => parties.get(party.did) === party.role), 'expect-mismatch')
  }
  check(!allowedPurposes || allowedPurposes.includes(proposal.purpose), 'purpose-not-allowed')
  for (const key of p.contents.keys()) check(proposal.subjects.some(s => key === s.id), 'invalid-policy')
}
