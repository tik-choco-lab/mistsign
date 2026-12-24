import type { JsonInput } from '../json.js'

export { parseDelegation, verifyDelegation } from './delegation.js'
export type { DelegationV1, DelegationOptions } from './delegation.js'
export { parseRevocation, verifyRevocation, evaluateRevocations } from './revocation.js'
export type { RevocationEntry, RevocationDocument, RevocationNotice, RevocationResult, RevocationEvaluation } from './revocation.js'
export { parseAllowedSigners, matchAllowedSigner } from './signers.js'
export type { AllowedSigner, SignerMatch, SignerMatchCode, SignerMatchOptions } from './signers.js'

/** Verification policy supplied by the verifier, not by the signer. */
export interface TrustPolicy {
  expect?: string
  signers?: JsonInput
  signerName?: string
  revocations?: readonly JsonInput[]
  requireTimestamp?: boolean
  /**
   * Reject any signature that carries a delegation, valid or not. `DelegationV1` does not
   * say what it was issued for, so a leaf delegated for another use also signs as its root.
   */
  directOnly?: boolean
}
