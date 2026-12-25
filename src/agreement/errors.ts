export type AgreementCode =
  | 'invalid-json' | 'invalid-utf8' | 'invalid-surrogate' | 'invalid-number' | 'duplicate-key'
  | 'document-too-large' | 'resource-limit' | 'unsupported-type' | 'unsupported-version'
  | 'unsupported-critical-extension' | 'invalid-format' | 'invalid-did' | 'invalid-time'
  | 'duplicate-party' | 'invalid-formation' | 'duplicate-subject' | 'invalid-reference'
  | 'agreement-id-mismatch' | 'decision-agreement-mismatch' | 'party-unlisted' | 'party-mismatch'
  | 'missing-signature' | 'signature-mismatch' | 'invalid-revocation' | 'attachment-target-mismatch'
  | 'content-mismatch' | 'digest-collision' | 'missing-content' | 'content-read-error' | 'expect-mismatch'
  | 'purpose-not-allowed' | 'invalid-signers' | 'invalid-policy' | 'crypto-error' | 'timestamp-unsupported'
  | 'timestamp-invalid' | 'timestamp-required' | 'timestamp-time-conflict' | 'future-signed-at'
  | 'invalid-delegation' | 'delegation-not-allowed' | 'revoked-without-timestamp' | 'revoked-at-or-after'
  | 'decision-after-deadline' | 'signer-root-required' | 'signer-type-mismatch' | 'signer-outside-period'
  | 'legacy-delegation' | 'invalid-grant' | 'missing-state' | 'invalid-state' | 'signer-stopped'
  | 'signer-unlisted' | 'extension-requirement-failed'

export type NoticeCode = 'conflicting-decisions' | 'self-declared-time' | 'identity-unchecked'
  | 'timestamp-late' | 'timestamp-token-rejected' | 'revocation-reported-by-other-root'
  | 'supersedes-unchecked' | 'unknown-noncritical-extension' | 'unverified-proof'
  | 'signer-period-self-declared'

const operational = new Set<AgreementCode>(['document-too-large', 'resource-limit', 'unsupported-type',
  'unsupported-version', 'unsupported-critical-extension', 'missing-content', 'content-read-error',
  'invalid-signers', 'invalid-policy', 'crypto-error', 'timestamp-unsupported'])

export class AgreementError extends Error {
  readonly status: 'error' | 'invalid'
  constructor(readonly code: AgreementCode, status?: 'error' | 'invalid', readonly decisionId?: string) {
    super(code)
    this.name = 'AgreementError'
    this.status = status ?? (operational.has(code) ? 'error' : 'invalid')
  }
}

export function check(condition: unknown, code: AgreementCode = 'invalid-format'): asserts condition {
  if (!condition) throw new AgreementError(code)
}
