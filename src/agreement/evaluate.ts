import { CLOCK_SKEW, MS, parseTime } from '../time.js'
import { evaluateGrant } from '../trust/grant.js'
import type { RevocationEvaluation } from '../trust/revocation.js'
import { matchSignerAt } from '../trust/signers.js'
import type { StateStore } from '../trust/state.js'
import { AgreementError, check } from './errors.js'
import type { AgreementCode, NoticeCode } from './errors.js'
import type { Policy } from './policy.js'
import { base64 } from './schema.js'
import { DECISION } from './types.js'
import type { Decision, DecisionResult, DecisionTime, Proposal, TimestampAttachment } from './types.js'

export type Tokens = [string, TimestampAttachment][]
async function evaluateTime(decisionId: string, d: Decision, tokens: Tokens, p: Policy): Promise<DecisionTime> {
  const rejectedTokens: string[] = []
  if (!tokens.length || !p.roots.length) {
    return { source: 'self-declared', at: d.signedAt, status: tokens.length ? 'unverified' : 'none', rejectedTokens }
  }
  const verify = p.opts.timestampVerifier
  check(verify, 'timestamp-unsupported')
  const digest = Uint8Array.from(decisionId.slice(7).match(/../g)!, s => parseInt(s, 16))
  let earliest: { time: bigint; at: string; tokenDigest: string } | undefined
  for (const [key, t] of tokens) {
    const tokenDigest = key.slice(key.indexOf('/') + 1)
    // Infrastructure failures are distinct from an invalid CMS token.
    const result = await verify(base64(t.tokenBase64), { digest: digest.slice(), roots: p.roots, now: p.nowMs })
    check(result?.status === 'verified' || result?.status === 'unverified', 'crypto-error')
    if (result.status === 'verified') {
      const at = result.genTime
      check(typeof at === 'string' && !at.startsWith('0000') &&
        /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(at), 'crypto-error')
      let time: bigint
      try { time = parseTime(at) } catch { throw new AgreementError('crypto-error') }
      if (time <= p.now + CLOCK_SKEW) {
        if (!earliest || time < earliest.time) earliest = { time, at, tokenDigest }
        continue
      }
    }
    rejectedTokens.push(tokenDigest)
  }
  return earliest ? { source: 'timestamp', status: 'verified', at: earliest.at, tokenDigest: earliest.tokenDigest, rejectedTokens }
    : { source: 'none', status: 'invalid', rejectedTokens }
}

export async function evaluateDecision(proposal: Proposal, decisionId: string, d: Decision,
  tokens: Tokens, p: Policy, revocations: RevocationEvaluation, states: StateStore): Promise<DecisionResult> {
  const time = await evaluateTime(decisionId, d, tokens, p)
  const at = time.at === undefined ? undefined : parseTime(time.at)
  const signed = parseTime(d.signedAt)
  const reasons = new Set<AgreementCode>()
  const notices = new Set<NoticeCode>()
  if (time.rejectedTokens.length) notices.add('timestamp-token-rejected')
  if (time.source === 'self-declared') notices.add('self-declared-time')
  if (signed > p.now + CLOCK_SKEW) reasons.add('future-signed-at')
  if (time.status === 'invalid') reasons.add('timestamp-invalid')
  if (time.source === 'timestamp' && at !== undefined) {
    if (signed > at + CLOCK_SKEW) reasons.add('timestamp-time-conflict')
    if (at - signed >= 3600_000n * MS) notices.add('timestamp-late')
  } else if (proposal.timePolicy === 'timestamp-required' || p.opts.requireTimestamp) reasons.add('timestamp-required')

  const timeProven = time.source === 'timestamp'
  const { grant, delegation } = d
  let grantResult: DecisionResult['grant']
  if (grant) {
    grantResult = { iss: grant.iss }
    if (at !== undefined) {
      const { valid, reason } = await evaluateGrant(grant, { use: 'agreement', res: d.agreementId, at, timeProven, holder: d.fromId,
        verifier: p.opts.verifier, stateDigest: d.stateDigest }, states)
      grantResult = { valid, iss: grant.iss, ...(reason && { reason }) }
      if (!valid) reasons.add('invalid-grant')
    }
  } else if (delegation) reasons.add('legacy-delegation')
  else if (at !== undefined && states.stopped(d.party, Number(at / MS), timeProven)) reasons.add('signer-stopped')
  if (p.opts.directOnly && (grant || delegation)) reasons.add('delegation-not-allowed')
  const revocation = revocations.revocation && { ...revocations.revocation }
  if (revocation) {
    revocation.beforeRevocation = time.source === 'timestamp' && at !== undefined && at < parseTime(revocation.revokedAt)
    if (!revocation.beforeRevocation) reasons.add(time.source === 'timestamp' ? 'revoked-at-or-after' : 'revoked-without-timestamp')
  }
  if (revocations.revocationNotices.length) notices.add('revocation-reported-by-other-root')
  if (proposal.expiresAt) {
    const end = parseTime(proposal.expiresAt)
    if (signed > end || (at !== undefined && at > end)) reasons.add('decision-after-deadline')
  }
  const identity: DecisionResult['identity'] = { checked: false }
  if (p.signers && at !== undefined && !delegation && (!grant || grantResult?.valid)) {
    // Empty leaf for delegated votes prevents a leaf-only row authenticating the party.
    const match = matchSignerAt(p.signers, grant ? '' : d.party, d.party, DECISION, '', at)
    if (match.matched) {
      identity.checked = true
      identity.name = match.matched.name
      if (match.periodChecked && time.source === 'self-declared') notices.add('signer-period-self-declared')
    } else for (const code of match.reasons) if (code !== 'signer-name-mismatch') reasons.add(code)
  }
  if (!identity.checked) notices.add('identity-unchecked')
  if (Object.keys(d.extensions ?? {}).length) notices.add('unknown-noncritical-extension')
  return { decisionId, decision: d.decision, party: d.party, fromId: d.fromId, signatureValid: true,
    eligible: !reasons.size, identity, time, ...(grantResult && { grant: grantResult }),
    ...(delegation && { delegation: { root: delegation.root, valid: false } }), ...(revocation && { revocation }),
    revocationNotices: revocations.revocationNotices, exclusions: [...reasons].sort(), notices: [...notices].sort() }
}
