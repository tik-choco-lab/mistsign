export type TimestampFailureCode =
  | 'timestamp-unsupported' | 'timestamp-too-large' | 'timestamp-malformed'
  | 'timestamp-imprint' | 'timestamp-algorithm' | 'timestamp-attributes'
  | 'timestamp-signer' | 'timestamp-ess' | 'timestamp-eku' | 'timestamp-signature'
  | 'timestamp-future' | 'timestamp-chain' | 'timestamp-roots' | 'invalid-time'

/** Machine-readable error codes, independent of UI language. */
export type ErrorCode =
  | 'invalid-json' | 'invalid-utf8' | 'invalid-surrogate' | 'invalid-number'
  | 'document-too-large' | 'invalid-did' | 'invalid-format' | 'missing-signature'
  | 'invalid-file-info' | 'invalid-file-size' | 'invalid-sha256' | 'invalid-time'
  | 'signature-mismatch' | 'file-mismatch' | 'future-signed-at'
  | 'invalid-delegation' | 'delegation-not-allowed' | 'legacy-delegation-not-allowed'
  | 'invalid-grant' | 'invalid-state' | 'state-conflict' | 'root-retired'
  | 'invalid-revocation' | 'invalid-signers'
  | 'signer-name-without-signers' | 'signer-name-mismatch' | 'signer-root-required'
  | 'signer-type-mismatch' | 'signer-outside-period' | 'signer-unlisted'
  | 'expect-mismatch' | 'revoked-without-timestamp' | 'timestamp-required'
  | TimestampFailureCode | 'timestamp-no-roots' | 'signed-at-after-timestamp' | 'revoked-at-timestamp'
  | 'missing-content' | 'content-read-error' | 'crypto-error'

export class MistsignError extends Error {
  constructor(readonly code: ErrorCode, options?: ErrorOptions) {
    super(code, options)
    this.name = 'MistsignError'
  }
}
