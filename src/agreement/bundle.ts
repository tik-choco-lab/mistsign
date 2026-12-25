import { utf8 } from '../bytes.js'
import { canonicalJson } from '../json.js'
import type { JsonObject } from '../json.js'
import { parseRevocation } from '../trust/revocation.js'
import type { RevocationDocument } from '../trust/revocation.js'
import { parseState, STATE_LIMIT } from '../trust/state.js'
import type { StateV1 } from '../trust/state.js'
import { bindDecision, parseDecision, verifyDecisionSignature } from './decision.js'
import { AgreementError, check } from './errors.js'
import { parseProposal } from './proposal.js'
import { array, base64, contentId, digest, digestHex, fields, header, mediaType, namespaced, object } from './schema.js'
import { BUNDLE_LIMIT, PROPOSAL_LIMIT, readDocument } from './strict.js'
import { BUNDLE } from './types.js'
import type { Attachments, Bundle, BundleInput, ContentAttachment, Decision, DecisionInput, ProofAttachment,
  Proposal, ProposalInput, TimestampAttachment } from './types.js'

type Evidence<T> = Map<string, T>
export interface EvidenceSet {
  decisions: Evidence<Decision>
  timestamps: Evidence<TimestampAttachment>
  contents: Evidence<ContentAttachment>
  proofs: Evidence<ProofAttachment>
  revocations: Evidence<JsonObject>
  states: Evidence<StateV1>
}
function emptySet(): EvidenceSet {
  return { decisions: new Map(), timestamps: new Map(), contents: new Map(), proofs: new Map(), revocations: new Map(), states: new Map() }
}
const limits = { decisions: 2048, timestamps: 2048, contents: 256, proofs: 256, revocations: 256, states: 256 }
function add<T>(map: Evidence<T>, key: string, value: T) {
  if (map.has(key)) check(canonicalJson(map.get(key)) === canonicalJson(value), 'digest-collision')
  else map.set(key, value)
}
/** All evidence keys are ASCII. Proposal/decision fields (including arrays) are never reordered. */
export function ordered<T>(map: Evidence<T>): [string, T][] {
  return [...map].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
}
export async function inspectBundle(input: BundleInput) {
  const wire = readDocument(input, BUNDLE_LIMIT)
  header(wire, BUNDLE)
  fields(wire, 'type v agreementId proposal decisions', 'contents timestamps revocations proofs states')
  object(wire.proposal)
  const proposal = parseProposal(wire.proposal as unknown as Proposal)
  const agreementId = contentId(proposal)
  check(wire.agreementId === agreementId, 'agreement-id-mismatch')
  for (const [key, max] of Object.entries(limits)) if (key in wire) array(wire[key], max)
  const bundle = wire as unknown as Bundle
  const evidence = emptySet()
  for (const item of bundle.decisions) {
    object(item)
    const d = parseDecision(item)
    bindDecision(proposal, agreementId, d)
    add(evidence.decisions, contentId(d), d)
  }
  const mismatches = new Set<string>()
  for (const c of bundle.contents ?? []) {
    fields(c, 'subjectId dataBase64')
    const subject = proposal.subjects.find(s => s.id === c.subjectId)
    check(subject, 'attachment-target-mismatch')
    check(!evidence.contents.has(c.subjectId))
    const data = base64(c.dataBase64)
    if (data.length !== subject.size || digest(data) !== subject.sha256) mismatches.add(subject.id)
    evidence.contents.set(c.subjectId, c)
  }
  for (const t of bundle.timestamps ?? []) {
    fields(t, 'decisionId tokenBase64')
    check(evidence.decisions.has(t.decisionId), 'attachment-target-mismatch')
    add(evidence.timestamps, t.decisionId + '/' + digest(base64(t.tokenBase64, 64 << 10)), t)
  }
  for (const p of bundle.proofs ?? []) {
    fields(p, 'type v target mediaType sha256 dataBase64')
    check(namespaced(p.type) && typeof p.v === 'number' && p.v > 0 && mediaType(p.mediaType) && digestHex(p.sha256))
    fields(p.target, 'kind id')
    check(p.target.kind === 'proposal' ? p.target.id === agreementId :
      p.target.kind === 'decision' && evidence.decisions.has(p.target.id), 'attachment-target-mismatch')
    check(digest(base64(p.dataBase64)) === p.sha256, 'content-mismatch')
    add(evidence.proofs, contentId(p), p)
  }
  for (const r of bundle.revocations ?? []) {
    object(r)
    check(utf8.encode(canonicalJson(r)).length <= PROPOSAL_LIMIT, 'document-too-large')
    if (Array.isArray(r.revoked)) array(r.revoked, 10000)
    add(evidence.revocations, contentId(r), r)
  }
  const revocations: RevocationDocument[] = []
  for (const [, r] of ordered(evidence.revocations)) {
    try { revocations.push(await parseRevocation(canonicalJson(r))) } catch { throw new AgreementError('invalid-revocation') }
  }
  for (const s of bundle.states ?? []) {
    object(s)
    check(utf8.encode(canonicalJson(s)).length <= STATE_LIMIT, 'document-too-large')
    try { await parseState(s) } catch { throw new AgreementError('invalid-state') }
    // A bundle must not spread the device list of someone who is not a party.
    check(proposal.parties.some(p => p.did === s.root), 'attachment-target-mismatch')
    add(evidence.states, contentId(s), s)
  }
  for (const [id, d] of ordered(evidence.decisions)) await verifyDecisionSignature(d, id)
  return { proposal, agreementId, evidence, mismatches, revocations }
}

export async function mergeBundles(inputs: readonly BundleInput[]): Promise<Bundle> {
  check(inputs.length > 0)
  const union = emptySet()
  let proposal: Proposal | undefined
  let agreementId = ''
  let proposalBytes = ''
  let size = 0
  function merge<T>(target: Map<string, T>, source: Map<string, T>, max: number) {
    for (const [id, value] of source) {
      if (!target.has(id)) {
        check(target.size < max, 'resource-limit')
        size += utf8.encode(canonicalJson(value)).length
        check(size <= BUNDLE_LIMIT, 'document-too-large')
      }
      add(target, id, value)
    }
  }
  for (const input of inputs) {
    const b = await inspectBundle(input)
    check(!b.mismatches.size, 'content-mismatch')
    const canonical = canonicalJson(b.proposal)
    if (!proposal) {
      proposal = b.proposal
      agreementId = b.agreementId
      proposalBytes = canonical
      size = utf8.encode(canonical).length
    } else {
      check(agreementId === b.agreementId, 'agreement-id-mismatch')
      check(canonical === proposalBytes, 'digest-collision')
    }
    merge(union.decisions, b.evidence.decisions, limits.decisions)
    merge(union.timestamps, b.evidence.timestamps, limits.timestamps)
    merge(union.revocations, b.evidence.revocations, limits.revocations)
    merge(union.states, b.evidence.states, limits.states)
    merge(union.contents, b.evidence.contents, limits.contents)
    merge(union.proofs, b.evidence.proofs, limits.proofs)
  }
  const values = <T>(m: Evidence<T>) => ordered(m).map(([, v]) => v)
  const bundle: Bundle = { type: BUNDLE, v: 1, agreementId, proposal: proposal!,
    decisions: values(union.decisions), contents: values(union.contents), proofs: values(union.proofs),
    timestamps: values(union.timestamps), revocations: values(union.revocations),
    // Omitted when empty: implementations without grants reject the unknown field.
    ...(union.states.size && { states: values(union.states) }) }
  check(utf8.encode(canonicalJson(bundle)).length <= BUNDLE_LIMIT, 'document-too-large')
  return bundle
}
export async function createBundle(input: ProposalInput, decisions: readonly DecisionInput[] = [],
  attachments: Attachments = {}): Promise<Bundle> {
  const proposal = parseProposal(input)
  array(decisions, limits.decisions)
  const aux = readDocument(attachments, BUNDLE_LIMIT)
  fields(aux, '', 'contents timestamps revocations proofs states')
  return mergeBundles([{ ...aux, type: BUNDLE, v: 1, agreementId: contentId(proposal), proposal,
    decisions: decisions.map(parseDecision) }])
}
