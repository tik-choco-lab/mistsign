/** Machine-readable error codes, independent of UI language. */
export type ErrorCode =
  | 'invalid-json' | 'invalid-utf8' | 'invalid-surrogate' | 'invalid-number'
  | 'document-too-large' | 'invalid-did' | 'invalid-format' | 'missing-signature'
  | 'invalid-file-info' | 'invalid-file-size' | 'invalid-sha256' | 'invalid-time'
  | 'signature-mismatch' | 'file-mismatch' | 'future-signed-at'
  | 'invalid-delegation' | 'invalid-revocation' | 'invalid-signers'
  | 'signer-name-without-signers' | 'signer-name-mismatch' | 'signer-root-required'
  | 'signer-type-mismatch' | 'signer-outside-period' | 'signer-unlisted'
  | 'expect-mismatch' | 'revoked-without-timestamp' | 'timestamp-required'
  | 'timestamp-unsupported' | 'missing-content' | 'content-read-error' | 'crypto-error'

export class MistsignError extends Error {
  constructor(readonly code: ErrorCode, options?: ErrorOptions) {
    super(code, options)
    this.name = 'MistsignError'
  }
}
