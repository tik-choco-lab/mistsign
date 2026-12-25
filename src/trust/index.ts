import type { JsonInput } from '../json.js'
import type { StateV1 } from './state.js'

export { parseDelegation, verifyDelegation } from './delegation.js'
export type { DelegationV1, DelegationOptions } from './delegation.js'
export { parseGrant } from './grant.js'
export type { GrantV1, GrantPurpose, ResultGrant } from './grant.js'
export { parseState, stateDigest } from './state.js'
export type { StateV1 } from './state.js'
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
  /** State records of the roots involved: device revocations, conflicts and replaced root keys. */
  states?: readonly (JsonInput | StateV1)[]
  /** Reject a signature made with a grant unless `states` has a record of its root from the last 24 hours. */
  requireState?: boolean
  /** The verifier's own DID. A grant restricted with `to` is accepted only by the DIDs it names. */
  verifier?: string
  /**
   * Accept `DelegationV1`, which does not say what it was issued for: a key delegated for chat
   * then also signs files as its root. Only for checking files signed before grants existed; the
   * result carries the `legacy-delegation` notice. Agreements have no such option.
   */
  allowLegacyDelegation?: boolean
  /** Accept only signatures made by the signer's own key: reject any grant or delegation, valid or not. */
  directOnly?: boolean
}
