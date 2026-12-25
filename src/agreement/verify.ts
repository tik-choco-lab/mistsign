import { hashContent } from '../content.js'
import { MistsignError } from '../errors.js'
import { canonicalJson } from '../json.js'
import { formatTime, parseTime } from '../time.js'
import { evaluateRevocations } from '../trust/revocation.js'
import type { RevocationDocument } from '../trust/revocation.js'
import { inspectBundle, ordered } from './bundle.js'
import { parseDecision } from './decision.js'
import { AgreementError, check } from './errors.js'
import type { NoticeCode } from './errors.js'
import { evaluateDecision } from './evaluate.js'
import type { Tokens } from './evaluate.js'
import { checkedHistory, checkExpectations, collectStates, localRevocations, preparePolicy } from './policy.js'
import type { Policy } from './policy.js'
import { parseProposal } from './proposal.js'
import { contentId } from './schema.js'
import { BUNDLE } from './types.js'
import type { AgreementOptions, AgreementResult, Attachments, BundleInput, ContentResult, Counts,
  DecisionInput, DecisionResult, EvaluatedAgreement, PartyResult, Proposal, ProposalInput } from './types.js'

type CheckedBundle = Awaited<ReturnType<typeof inspectBundle>>

async function inspectContents(b: CheckedBundle, p: Policy) {
  const contents: ContentResult[] = []
  for (const s of b.proposal.subjects) {
    let present = s.inlineBase64 !== undefined || b.evidence.contents.has(s.id)
    let mismatch = b.mismatches.has(s.id)
    if (p.contents.has(s.id)) {
      present = true
      try {
        const h = await hashContent(p.contents.get(s.id)!, s.size)
        mismatch ||= h.size !== s.size || h.sha256 !== s.sha256
      } catch { throw new AgreementError('content-read-error') }
    }
    contents.push({ subjectId: s.id, status: mismatch ? 'mismatch' : present ? 'verified' : 'missing' })
  }
  return contents
}

function tally(proposal: Proposal, decisions: DecisionResult[]) {
  const counts = (): Counts => ({ total: 0, accepted: 0, negative: 0, unanswered: 0 })
  const total = counts()
  const roleCounts: Record<string, Counts> = Object.create(null)
  const parties: PartyResult[] = proposal.parties.map(({ did, role }) => {
    const eligible = decisions.filter(d => d.party === did && d.eligible)
    const choices = new Set(eligible.map(d => d.decision))
    const negatives = (['reject', 'withdraw'] as const).filter(choice => choices.has(choice))
    const vote = negatives.length ? 'negative' : choices.has('accept') ? 'accepted' : 'unanswered'
    const roleCount = roleCounts[role] ??= counts()
    roleCount.total++
    roleCount[vote]++
    total.total++
    total[vote]++
    return { did, role, vote, decisionIds: eligible.map(d => d.decisionId), negatives,
      conflict: choices.has('accept') && negatives.length > 0 }
  })
  const f = proposal.formation
  let missingRequirements: EvaluatedAgreement['missingRequirements']
  let satisfied = true, possible = true
  function shortfall(min: number, c: Counts) {
    satisfied &&= c.accepted >= min
    possible &&= c.accepted + c.unanswered >= min
    return Math.max(0, min - c.accepted)
  }
  if (f.mode === 'roles') {
    missingRequirements = Object.fromEntries(Object.entries(f.required).map(([r, n]) => [r, shortfall(n, roleCounts[r])]))
  } else missingRequirements = shortfall(f.mode === 'all' ? total.total : f.minAccept, total)
  return { counts: total, roleCounts, parties, missingRequirements, satisfied, possible }
}

function assurance<A extends string, B extends string>(values: boolean[], yes: A, no: B): A | B | 'mixed' | 'none' {
  if (!values.length) return 'none'
  if (values.every(Boolean)) return yes
  return values.some(Boolean) ? 'mixed' : no
}

function indexRevocations(docs: RevocationDocument[]) {
  // The same signed evidence may arrive through both channels. Stable traversal
  // also fixes the displayed reason when two issuances report the same instant.
  const byLeaf = new Map<string, RevocationDocument[]>()
  for (const [, doc] of ordered(new Map(docs.map(r => [canonicalJson(r), r])))) {
    for (const entry of doc.revoked) {
      const rows = byLeaf.get(entry.leaf) ?? []
      rows.push({ issuer: doc.issuer, issuedAt: doc.issuedAt, revoked: [entry] })
      byLeaf.set(entry.leaf, rows)
    }
  }
  return byLeaf
}

export async function verifyAgreement(input: BundleInput, options: AgreementOptions = {}): Promise<AgreementResult> {
  try {
    const p = preparePolicy(options)
    const b = await inspectBundle(input)
    const byLeaf = indexRevocations([...b.revocations, ...await localRevocations(p)])
    const { proposal, agreementId, evidence } = b
    const states = await collectStates(p, ordered(evidence.states).map(([, s]) => s))
    checkExpectations(proposal, agreementId, p)
    if (proposal.timePolicy === 'timestamp-required' || p.opts.requireTimestamp || (p.roots.length && evidence.timestamps.size)) {
      check(p.opts.timestampVerifier, 'timestamp-unsupported')
    }
    const contents = await inspectContents(b, p)
    if (contents.some(c => c.status === 'mismatch')) {
      return { status: 'invalid', errors: ['content-mismatch'], contentStatus: 'mismatch', contents }
    }
    const contentStatus = contents.some(c => c.status === 'missing') ? 'missing' : 'verified'
    if (contentStatus === 'missing' && p.opts.requireContent) return { status: 'error', errors: ['missing-content'], contentStatus, contents }

    const tokens = new Map<string, Tokens>()
    for (const entry of ordered(evidence.timestamps)) {
      const id = entry[1].decisionId
      const list = tokens.get(id) ?? []
      list.push(entry)
      tokens.set(id, list)
    }
    const decisions: DecisionResult[] = []
    const notices = new Set<NoticeCode>()
    for (const [id, d] of ordered(evidence.decisions)) {
      const rev = evaluateRevocations(byLeaf.get(d.fromId) ?? [], d.grant?.iss ?? d.delegation?.root ?? '', d.fromId)
      const result = await evaluateDecision(proposal, id, d, tokens.get(id) ?? [], p, rev, states)
      decisions.push(result)
      for (const n of result.notices) notices.add(n)
    }
    const eligible = decisions.filter(d => d.eligible)
    const { possible, satisfied, ...votes } = tally(proposal, decisions)
    const deadlinePassed = !!proposal.expiresAt && p.now > parseTime(proposal.expiresAt)
    if (!checkedHistory(proposal, agreementId, p.previous)) notices.add('supersedes-unchecked')
    if (Object.keys(proposal.extensions ?? {}).length) notices.add('unknown-noncritical-extension')
    if (evidence.proofs.size) notices.add('unverified-proof')
    if (votes.parties.some(party => party.conflict)) notices.add('conflicting-decisions')
    return { status: satisfied ? 'formed' : !possible ? 'rejected' : deadlinePassed ? 'expired' : 'pending',
      agreementId, evaluatedAt: formatTime(p.now), deadlinePassed, ...votes, decisions, contents, contentStatus,
      timeAssurance: assurance(eligible.map(d => d.time.source === 'timestamp'), 'timestamp', 'self-declared'),
      identityAssurance: assurance(eligible.map(d => d.identity.checked), 'checked', 'unchecked'),
      errors: [], notices: [...notices].sort() }
  } catch (err) {
    if (err instanceof AgreementError) return { status: err.status, errors: [err.code], ...(err.decisionId && { decisionId: err.decisionId }) }
    if (err instanceof MistsignError && err.code === 'invalid-signers') return { status: 'error', errors: [err.code] }
    return { status: 'error', errors: ['crypto-error'] }
  }
}

/** Return the individual eligibility report. Fatal bundle/policy errors throw AgreementError. */
export async function verifyDecision(input: ProposalInput, decision: DecisionInput, options?: AgreementOptions,
  attachments?: Attachments): Promise<DecisionResult> {
  const proposal = parseProposal(input)
  const result = await verifyAgreement({ ...attachments, type: BUNDLE, v: 1, agreementId: contentId(proposal),
    proposal, decisions: [parseDecision(decision)] }, options)
  if (!('decisions' in result)) throw new AgreementError(result.errors[0], result.status, result.decisionId)
  return result.decisions[0]
}
