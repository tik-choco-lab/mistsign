import { decodeEd25519Signature, utf8 } from '../bytes.js'
import { MistsignError } from '../errors.js'
import { formatTime, nowInstant } from '../time.js'
import { verifyDelegationAt } from '../trust/delegation.js'
import { signWire, verifyWire } from '../wire.js'
import type { DidSigner } from '../wire.js'
import { AgreementError, check } from './errors.js'
import { parseProposal } from './proposal.js'
import { contentId, did, extensions, fields, header, id, timestamp } from './schema.js'
import { DECISION_LIMIT, readDocument } from './strict.js'
import { DECISION } from './types.js'
import type { Choice, Decision, DecisionInput, DecisionOptions, Proposal, ProposalInput } from './types.js'

export function parseDecision(input: DecisionInput): Decision {
  const d = readDocument(input, DECISION_LIMIT)
  header(d, DECISION)
  check('signature' in d, 'missing-signature')
  fields(d, 'type v agreementId party fromId decision signedAt signature', 'comment delegation extensions criticalExtensions')
  check(id(d.agreementId) && (d.decision === 'accept' || d.decision === 'reject' || d.decision === 'withdraw'))
  did(d.party)
  did(d.fromId)
  timestamp(d.signedAt)
  check(decodeEd25519Signature(d.signature), 'signature-mismatch')
  if ('comment' in d) {
    check(typeof d.comment === 'string')
    check(utf8.encode(d.comment).length <= 4096, 'resource-limit')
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
  check(d.delegation ? d.party === d.delegation.root && d.fromId === d.delegation.leaf : d.party === d.fromId, 'party-mismatch')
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
  const { signedAt, ...optional } = options
  const fromId = signer.did
  check(signedAt === undefined || signedAt instanceof Date || Number.isSafeInteger(signedAt), 'invalid-time')
  let at: bigint
  try { at = nowInstant(signedAt) } catch { throw new AgreementError('invalid-time') }
  fields(optional, '', 'party comment delegation extensions criticalExtensions')
  const d = parseDecision({ ...optional, type: DECISION, v: 1, agreementId: proposalId, decision, fromId,
    party: 'party' in optional ? optional.party! : optional.delegation?.root ?? fromId, signedAt: formatTime(at), signature: 'A'.repeat(86) })
  bindDecision(proposal, proposalId, d)
  if (proposal.expiresAt) check(at <= timestamp(proposal.expiresAt), 'decision-after-deadline')
  if (d.delegation) check(await verifyDelegationAt(d.delegation, at, fromId), 'invalid-delegation')
  try {
    d.signature = await signWire({ ...d }, signer)
  } catch (err) {
    throw new AgreementError(err instanceof MistsignError && err.code === 'signature-mismatch' ? err.code : 'crypto-error')
  }
  return d
}
