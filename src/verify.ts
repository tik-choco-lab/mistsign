import { hex, sha256, utf8 } from './bytes.js'
import { basename, hashContent, inputName } from './content.js'
import type { FileInput, ProgressCallback } from './content.js'
import { isEd25519DidKey } from './didKey.js'
import type { ErrorCode } from './errors.js'
import { canonicalJson, isObject, MAX_SIGNATURE_SIZE, parseStrictJson } from './json.js'
import type { JsonInput } from './json.js'
import { SIGNATURE_TYPE } from './sign.js'
import type { SignatureFileInfo } from './sign.js'
import { CLOCK_SKEW, formatTime, MS, nowInstant, parseTime } from './time.js'
import type { Instant, TimeInput } from './time.js'
import { verifyTimestampWithRoots } from './timestamp/verify.js'
import { parseRoots } from './timestamp/x509.js'
import type { Certificate, CertificateInput } from './timestamp/x509.js'
import { verifyDelegationAt } from './trust/delegation.js'
import { evaluateRevocations, parseRevocation } from './trust/revocation.js'
import type { RevocationDocument, RevocationNotice, RevocationResult } from './trust/revocation.js'
import { matchSignerAt, parseAllowedSigners } from './trust/signers.js'
import type { AllowedSigner } from './trust/signers.js'
import type { TrustPolicy } from './trust/index.js'
import { verifyWire } from './wire.js'

export interface VerifyOptions extends TrustPolicy {
  now?: TimeInput
  /** Detached RFC 3161 TimeStampToken in DER. */
  timestamp?: Uint8Array
  /** Trusted DER certificates or PEM bundles. Omit to leave the token unverified. */
  tsaRoots?: readonly CertificateInput[]
}
export interface VerifyInput {
  signature: JsonInput
  content?: FileInput
  /** Defaults to File.name, or empty if the input has no name. */
  contentName?: string
  options?: VerifyOptions
  progress?: ProgressCallback
}
export type VerificationStatus = 'verified' | 'signer-unconfirmed' | 'invalid' | 'error'
export type NoticeCode = 'signer-period-self-declared' | 'timestamp-late'
export interface ResultSigner { id: string; leaf: string; root?: string; delegated: boolean; name?: string }
export interface ResultIdentity { checked: boolean; by: ('signers' | 'expect')[] }
export interface ResultTime {
  source: 'self-declared' | 'timestamp'
  at: string
  timestamp: ResultTimestamp
}
export interface ResultTimestamp {
  status: 'none' | 'unverified' | 'verified'
  digest: string
  genTime?: string
  accuracyMs?: number
  tsa?: string
}
export interface ResultDelegation { valid: boolean; iat: string; exp: string }
export interface VerificationResult {
  valid: boolean
  signer: ResultSigner
  identity: ResultIdentity
  signedAt: string
  time: ResultTime
  comment?: string
  file: SignatureFileInfo & { nameMatches: boolean }
  delegation?: ResultDelegation
  notices: NoticeCode[]
  errors: ErrorCode[]
  revocation?: RevocationResult
  revocationNotices: RevocationNotice[]
}
export type VerifyOutcome =
  | { status: 'verified' | 'signer-unconfirmed'; exitCode: 0; result: VerificationResult }
  | { status: 'invalid'; exitCode: 2; result: VerificationResult }
  | { status: 'error'; exitCode: 1; diagnostic: ErrorCode }

const inputError = (diagnostic: ErrorCode): VerifyOutcome => ({ status: 'error', exitCode: 1, diagnostic })
const text = (value: unknown): string => typeof value === 'string' ? value : ''

/**
 * Verify a detached signature and evaluate verifier-supplied trust conditions.
 * Result field population follows tc-sign's early-return order; input errors
 * have no result, whereas invalid signatures/conditions retain partial results.
 */
export async function verify(input: VerifyInput): Promise<VerifyOutcome> {
  const opts = input.options ?? {}
  let roots: Certificate[] | undefined
  try { if (opts.tsaRoots !== undefined) roots = parseRoots(opts.tsaRoots) }
  catch { return inputError('timestamp-roots') }
  const name = basename(input.contentName ?? inputName(input.content) ?? '')
  const result: VerificationResult = {
    valid: false, signer: { id: '', leaf: '', delegated: false },
    identity: { checked: false, by: [] }, signedAt: '',
    time: { source: 'self-declared', at: '', timestamp: { status: opts.timestamp === undefined ? 'none' : 'unverified', digest: '' } },
    file: { name: '', size: 0, sha256: '', nameMatches: false },
    notices: [], errors: [], revocationNotices: [],
  }
  const invalid = (...codes: ErrorCode[]): VerifyOutcome => {
    result.errors.push(...codes)
    return { status: 'invalid', exitCode: 2, result }
  }
  if (opts.signerName && opts.signers === undefined) return inputError('signer-name-without-signers')
  let signers: AllowedSigner[] | undefined
  try {
    if (opts.signers !== undefined) signers = parseAllowedSigners(opts.signers)
  } catch { return inputError('invalid-signers') }
  const revocations: RevocationDocument[] = []
  try {
    for (const raw of opts.revocations ?? []) revocations.push(await parseRevocation(raw))
  } catch { return inputError('invalid-revocation') }
  let now: Instant
  try { now = nowInstant(opts.now) } catch { return inputError('invalid-time') }
  // Go treats the 1 MiB bound as an input error, unlike invalid JSON.
  if (typeof input.signature === 'string') {
    if (input.signature.length > MAX_SIGNATURE_SIZE || utf8.encode(input.signature).length > MAX_SIGNATURE_SIZE) {
      return inputError('document-too-large')
    }
  } else if (input.signature.byteLength > MAX_SIGNATURE_SIZE) {
    return inputError('document-too-large')
  }
  let wire: Record<string, unknown>
  try {
    const decoded = parseStrictJson(input.signature, 'signature')
    if (!isObject(decoded)) return invalid('invalid-json')
    wire = decoded
  } catch { return invalid('invalid-json') }
  if (wire.type !== SIGNATURE_TYPE || wire.v !== 1) return invalid('invalid-format')
  const leaf = wire.fromId
  if (!isEd25519DidKey(leaf)) return invalid('invalid-did')
  result.signer = { id: leaf, leaf, delegated: false }
  if (typeof wire.signature !== 'string') return invalid('missing-signature')
  if (!isObject(wire.file)) return invalid('invalid-file-info')
  const fileSize = wire.file.size, digest = wire.file.sha256
  if (typeof fileSize !== 'number' || !Number.isSafeInteger(fileSize) || fileSize < 0) return invalid('invalid-file-size')
  if (typeof digest !== 'string' || !/^[0-9a-fA-F]{64}$/.test(digest)) return invalid('invalid-sha256')
  const recordedName = text(wire.file.name)
  result.file = { name: recordedName, size: fileSize === 0 ? 0 : fileSize, sha256: digest, nameMatches: name !== '' && recordedName === name }
  let signedTime: Instant
  try { signedTime = parseTime(wire.signedAt) } catch { return invalid('invalid-time') }
  result.signedAt = wire.signedAt as string
  result.time.at = formatTime(signedTime)
  if (typeof wire.comment === 'string') result.comment = wire.comment
  let sigDigest: Uint8Array
  try {
    if (!await verifyWire(wire)) return invalid('signature-mismatch')
    sigDigest = await sha256(utf8.encode(canonicalJson(wire)))
    result.time.timestamp.digest = hex(sigDigest)
  } catch { return inputError('crypto-error') }
  if (input.content === undefined) return inputError('missing-content')
  result.file.nameMatches = recordedName === name
  try {
    const hash = await hashContent(input.content, fileSize, input.progress)
    if (hash.size !== fileSize || hash.sha256 !== digest.toLowerCase()) return invalid('file-mismatch')
  } catch { return inputError('content-read-error') }
  if (signedTime > now + CLOCK_SKEW) return invalid('future-signed-at')
  let judgeTime = signedTime
  if (opts.timestamp !== undefined && roots !== undefined) {
    const ts = await verifyTimestampWithRoots(opts.timestamp, sigDigest, roots, now)
    if (ts.status === 'unverified') return invalid(ts.reason)
    judgeTime = parseTime(ts.genTime)
    result.time.source = 'timestamp'
    result.time.at = formatTime(judgeTime)
    result.time.timestamp = { status: 'verified', digest: result.time.timestamp.digest, genTime: result.time.at, tsa: ts.tsa }
    if (ts.accuracyNs !== undefined) result.time.timestamp.accuracyMs = Number(ts.accuracyNs / MS)
    if (signedTime > judgeTime + CLOCK_SKEW) return invalid('signed-at-after-timestamp')
    if (judgeTime - signedTime >= 3_600_000n * MS) result.notices.push('timestamp-late')
  }
  if (opts.requireTimestamp && result.time.timestamp.status !== 'verified') return invalid('timestamp-required')

  let delegationRoot = ''
  if (Object.hasOwn(wire, 'delegation')) {
    result.delegation = { valid: false, iat: '', exp: '' }
    if (isObject(wire.delegation)) {
      const d = wire.delegation
      delegationRoot = text(d.root)
      result.delegation.iat = text(d.iat)
      result.delegation.exp = text(d.exp)
      if (await verifyDelegationAt(d, judgeTime, leaf)) {
        result.delegation.valid = true
        result.signer = { id: delegationRoot, root: delegationRoot, leaf, delegated: true }
      }
    }
  }
  const applied = evaluateRevocations(revocations, delegationRoot, leaf)
  result.revocationNotices = applied.revocationNotices
  if (applied.revocation) {
    result.revocation = applied.revocation
    if (result.time.timestamp.status !== 'verified') return invalid('revoked-without-timestamp')
    if (judgeTime >= parseTime(applied.revocation.revokedAt)) return invalid('revoked-at-timestamp')
    result.revocation.beforeRevocation = true
  }
  // An invalid delegation is refused too, not downgraded to a direct leaf signature (as in agreements).
  if (opts.directOnly && result.delegation) return invalid('delegation-not-allowed')
  if (opts.expect && opts.expect !== result.signer.id && opts.expect !== leaf) return invalid('expect-mismatch')
  if (signers !== undefined) {
    const match = matchSignerAt(signers, leaf, result.signer.root ?? '', SIGNATURE_TYPE, opts.signerName ?? '', judgeTime)
    if (match.periodChecked && result.time.source === 'self-declared') result.notices.push('signer-period-self-declared')
    if (!match.matched) return invalid(...match.reasons)
    result.signer.name = match.matched.name
    result.identity.by.push('signers')
  }
  if (opts.expect) result.identity.by.push('expect')
  result.identity.checked = result.identity.by.length > 0
  result.valid = true
  return { status: result.identity.checked ? 'verified' : 'signer-unconfirmed', exitCode: 0, result }
}
