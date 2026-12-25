import { decodeEd25519Signature, utf8 } from '../bytes.js'
import { MistsignError } from '../errors.js'
import { canonicalJson } from '../json.js'
import { formatTime, MS, nowInstant } from '../time.js'
import { evaluateGrant, GRANT_LIMIT } from '../trust/grant.js'
import { loadStates, parseState, stateDigest } from '../trust/state.js'
import type { StateV1 } from '../trust/state.js'
import { signWire, verifyWire } from '../wire.js'
import type { DidSigner } from '../wire.js'
import { AgreementError, check } from './errors.js'
import { parseProposal } from './proposal.js'
import { contentId, did, digestHex, extensions, fields, header, id, object, timestamp } from './schema.js'
import { DECISION_LIMIT, readDocument } from './strict.js'
import { DECISION } from './types.js'
import type { Choice, Decision, DecisionInput, DecisionOptions, Proposal, ProposalInput } from './types.js'

export function parseDecision(input: DecisionInput): Decision {
  const d = readDocument(input, DECISION_LIMIT)
  header(d, DECISION)
  check('signature' in d, 'missing-signature')
  fields(d, 'type v agreementId party fromId decision signedAt signature', 'comment grant stateDigest delegation extensions criticalExtensions')
  check(id(d.agreementId) && (d.decision === 'accept' || d.decision === 'reject' || d.decision === 'withdraw'))
  did(d.party)
  did(d.fromId)
  timestamp(d.signedAt)
  check(decodeEd25519Signature(d.signature), 'signature-mismatch')
  if ('comment' in d) {
    check(typeof d.comment === 'string')
    check(utf8.encode(d.comment).length <= 4096, 'resource-limit')
  }
  check('grant' in d === 'stateDigest' in d && !('grant' in d && 'delegation' in d))
  if ('grant' in d) {
    // The other fields are judged per decision, so that a bad grant excludes only its own vote.
    object(d.grant)
    check(utf8.encode(canonicalJson(d.grant)).length <= GRANT_LIMIT, 'resource-limit')
    did(d.grant.iss)
    did(d.grant.aud)
    check(digestHex(d.stateDigest))
  }
  if ('delegation' in d) {
    const g = d.delegation
    fields(g, 'v root leaf iat exp sig')
    check(g.v === 1)
    did(g.root)
    did(g.leaf)
    timestamp(g.iat)
    timestamp(g.exp)
    check(decodeEd25519Signature(g.sig))
  }
  extensions(d)
  return d as unknown as Decision
}

export function bindDecision(proposal: Proposal, proposalId: string, d: Decision) {
  check(d.agreementId === proposalId, 'decision-agreement-mismatch')
  check(proposal.parties.some(p => p.did === d.party), 'party-unlisted')
  const [party, signer] = d.grant ? [d.grant.iss, d.grant.aud] : d.delegation ? [d.delegation.root, d.delegation.leaf] : [d.fromId, d.fromId]
  check(d.party === party && d.fromId === signer, 'party-mismatch')
}

export function decisionId(input: DecisionInput): string { return contentId(parseDecision(input)) }

export async function verifyDecisionSignature(d: Decision, decisionId: string) {
  check(globalThis.crypto?.subtle, 'crypto-error')
  if (!await verifyWire({ ...d })) throw new AgreementError('signature-mismatch', 'invalid', decisionId)
}

export async function signDecision(input: ProposalInput, decision: Choice, signer: DidSigner,
  options: DecisionOptions = {}): Promise<Decision> {
  const proposal = parseProposal(input)
  const proposalId = contentId(proposal)
  const { signedAt, state: stateInput, ...optional } = options
  const fromId = signer.did
  check(signedAt === undefined || signedAt instanceof Date || Number.isSafeInteger(signedAt), 'invalid-time')
  let at: bigint
  try { at = nowInstant(signedAt) } catch { throw new AgreementError('invalid-time') }
  check(!('delegation' in optional), 'legacy-delegation')
  fields(optional, '', 'party comment grant extensions criticalExtensions')
  check(optional.grant === undefined || stateInput !== undefined, 'missing-state')
  check(optional.grant !== undefined || stateInput === undefined)
  const party = 'party' in optional ? optional.party! : optional.grant?.iss ?? fromId
  const snapshot = readDocument(optional, DECISION_LIMIT)
  let state: StateV1 | undefined
  if (stateInput !== undefined) {
    try { state = await parseState(stateInput) } catch { throw new AgreementError('invalid-state') }
    check(state.root === optional.grant?.iss, 'invalid-state')
  }
  const d = parseDecision({ ...snapshot, ...(state && { stateDigest: await stateDigest(state) }), type: DECISION, v: 1,
    agreementId: proposalId, decision, fromId, party, signedAt: formatTime(at), signature: 'A'.repeat(86) } as Decision)
  bindDecision(proposal, proposalId, d)
  if (proposal.expiresAt) check(at <= timestamp(proposal.expiresAt), 'decision-after-deadline')
  if (d.grant) {
    const { valid } = await evaluateGrant(d.grant, { use: 'agreement', res: proposalId, at, timeProven: false, holder: fromId,
      verifier: d.grant.to?.[0], stateDigest: d.stateDigest }, await loadStates([state!], Number(at / MS)))
    check(valid, 'invalid-grant')
  }
  try {
    d.signature = await signWire({ ...d }, signer)
  } catch (err) {
    throw new AgreementError(err instanceof MistsignError && err.code === 'signature-mismatch' ? err.code : 'crypto-error')
  }
  return d
}
