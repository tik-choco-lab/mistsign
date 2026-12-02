import type { FileInput } from '../content.js'
import type { JsonInput, JsonObject, JsonValue } from '../json.js'
import type { TimeInput } from '../time.js'
import type { DelegationV1 } from '../trust/delegation.js'
import type { RevocationEvaluation } from '../trust/revocation.js'
import type { AgreementCode, NoticeCode } from './errors.js'

export const PROPOSAL = 'mistsign:agreement'
export const DECISION = 'mistsign:agreement-decision'
export const BUNDLE = 'mistsign:agreement-bundle'
export interface Extensions {
  extensions?: Record<string, { v: number; data: JsonValue }>
  criticalExtensions?: string[]
}
export interface Subject {
  id: string
  sha256: string
  size: number
  mediaType: string
  name?: string
  inlineBase64?: string
}
export interface Party { did: string; role: string; displayName?: string }
export type Formation = { mode: 'all' } | { mode: 'threshold'; minAccept: number }
  | { mode: 'roles'; required: Record<string, number> }
export type Terms = { mode: 'inline'; mediaType: 'text/plain' | 'text/markdown'; text: string }
  | { mode: 'subject'; subjectId: string }
export interface Proposal extends Extensions {
  type: typeof PROPOSAL
  v: 1
  nonce: string
  purpose: string
  createdAt: string
  expiresAt?: string
  proposer?: string
  subjects: Subject[]
  terms: Terms
  parties: Party[]
  formation: Formation
  timePolicy: 'self-declared-ok' | 'timestamp-required'
  supersedes?: string
}
export type ProposalFields = Omit<Proposal, 'type' | 'v' | 'nonce'>
export type ProposalInput = Proposal | JsonInput
export type Choice = 'accept' | 'reject' | 'withdraw'
export interface Decision extends Extensions {
  type: typeof DECISION
  v: 1
  agreementId: string
  decision: Choice
  party: string
  fromId: string
  signedAt: string
  signature: string
  comment?: string
  delegation?: DelegationV1
}
export interface DecisionOptions extends Extensions {
  signedAt?: TimeInput
  party?: string
  comment?: string
  delegation?: DelegationV1
}
export type DecisionInput = Decision | JsonInput
export interface TimestampAttachment { decisionId: string; tokenBase64: string }
export interface ContentAttachment { subjectId: string; dataBase64: string }
export interface ProofAttachment {
  type: string
  v: number
  target: { kind: 'proposal' | 'decision'; id: string }
  mediaType: string
  sha256: string
  dataBase64: string
}
export interface Attachments {
  timestamps?: TimestampAttachment[]
  proofs?: ProofAttachment[]
  contents?: ContentAttachment[]
  revocations?: JsonObject[]
}
export interface Bundle extends Attachments {
  type: typeof BUNDLE
  v: 1
  agreementId: string
  proposal: Proposal
  decisions: Decision[]
}
export type BundleInput = Bundle | JsonInput

/** The /timestamp verifyTimestamp entry point satisfies this interface directly. */
export type TimestampVerifier = (token: Uint8Array, options: {
  digest: Uint8Array
  roots: readonly JsonInput[]
  now: number
}) => Promise<{ status: 'verified'; genTime: string } | { status: 'unverified'; reason: string }>
export interface AgreementOptions {
  now?: TimeInput
  expectedAgreementId?: string
  /** Locally available revision history, indexed by the expected proposal ID. */
  previousProposals?: Readonly<Record<string, ProposalInput>>
  expectedParties?: readonly Pick<Party, 'did' | 'role'>[]
  allowedPurposes?: readonly string[]
  requireTimestamp?: boolean
  /** Defaults to the built-in RFC 3161 verifier. null denotes unavailable capability. */
  timestampVerifier?: TimestampVerifier | null
  tsaRoots?: readonly JsonInput[]
  signers?: JsonInput
  revocations?: readonly JsonInput[]
  directOnly?: boolean
  requireContent?: boolean
  contents?: Readonly<Record<string, FileInput>>
}
export interface ContentResult { subjectId: string; status: 'verified' | 'missing' | 'mismatch' }
export interface DecisionTime {
  source: 'self-declared' | 'timestamp' | 'none'
  status: 'none' | 'unverified' | 'invalid' | 'verified'
  at?: string
  tokenDigest?: string
  rejectedTokens: string[]
}
export interface DecisionResult extends RevocationEvaluation {
  decisionId: string
  decision: Choice
  party: string
  fromId: string
  signatureValid: true
  eligible: boolean
  time: DecisionTime
  delegation?: { valid?: boolean; root: string }
  identity: { checked: boolean; name?: string }
  exclusions: AgreementCode[]
  notices: NoticeCode[]
}
export interface Counts { total: number; accepted: number; negative: number; unanswered: number }
export interface PartyResult {
  did: string
  role: string
  vote: 'accepted' | 'negative' | 'unanswered'
  decisionIds: string[]
  negatives: ('reject' | 'withdraw')[]
  conflict: boolean
}
export interface EvaluatedAgreement {
  status: 'formed' | 'pending' | 'rejected' | 'expired'
  agreementId: string
  evaluatedAt: string
  deadlinePassed: boolean
  counts: Counts
  roleCounts: Record<string, Counts>
  parties: PartyResult[]
  decisions: DecisionResult[]
  contents: ContentResult[]
  contentStatus: 'missing' | 'verified'
  missingRequirements: number | Record<string, number>
  timeAssurance: 'none' | 'self-declared' | 'timestamp' | 'mixed'
  identityAssurance: 'none' | 'checked' | 'unchecked' | 'mixed'
  errors: AgreementCode[]
  notices: NoticeCode[]
}
export interface AgreementFailure {
  status: 'invalid' | 'error'
  errors: AgreementCode[]
  decisionId?: string
  contents?: ContentResult[]
  contentStatus?: ContentResult['status']
}
export type AgreementResult = EvaluatedAgreement | AgreementFailure
