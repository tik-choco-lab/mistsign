import type { TimestampFailureCode } from '../errors.js'
import { CLOCK_SKEW, formatTime, nowInstant } from '../time.js'
import type { TimeInput } from '../time.js'
import { selectSigner, signedData, signerInfo, signingAttributes, tstInfo, verifyESS } from './cms.js'
import { digestAlgorithm, verifySignature } from './crypto.js'
import { check, equal } from './der.js'
import { parseRoots, timestampEKU, verifyChain } from './x509.js'
import type { Certificate, CertificateInput } from './x509.js'

export type { CertificateInput, TimestampFailureCode }
export interface VerifyTimestampOptions {
  /** SHA-256 digest of the timestamped data, exactly 32 bytes. */
  digest: Uint8Array
  /** Each entry is one DER certificate or a PEM certificate bundle. */
  roots?: readonly CertificateInput[]
  now?: TimeInput
}

export interface TimestampInfo {
  /** UTC RFC 3339 with up to nine fractional digits. */
  genTime: string
  tsa: string
  accuracyNs?: bigint
}
export type TimestampResult =
  | ({ status: 'verified' } & TimestampInfo)
  | ({ status: 'unverified'; reason: 'timestamp-no-roots' } & TimestampInfo)
  | { status: 'unverified'; reason: TimestampFailureCode }

/** Verify a DER TimeStampToken offline. Only 'verified' establishes trusted time.
 * With roots omitted, a successful signature check returns the TSA's claims
 * with reason 'timestamp-no-roots', matching tc-sign's standalone inspection.
 */
export async function verifyTimestamp(token: Uint8Array, options: VerifyTimestampOptions): Promise<TimestampResult> {
  let roots: Certificate[] | undefined
  try { if (options.roots !== undefined) roots = parseRoots(options.roots) }
  catch { return { status: 'unverified', reason: 'timestamp-roots' } }
  try { return await verifyTimestampWithRoots(token, options.digest, roots, nowInstant(options.now)) }
  catch { return { status: 'unverified', reason: 'invalid-time' } }
}

/** Internal entry point for verify(), which validates verifier inputs first. */
export async function verifyTimestampWithRoots(token: Uint8Array, digest: Uint8Array,
  roots: Certificate[] | undefined, now: bigint): Promise<TimestampResult> {
  let reason: TimestampFailureCode = 'timestamp-malformed'
  try {
    if (!token.length) return { status: 'unverified', reason: 'timestamp-unsupported' }
    if (token.length > 65536) return { status: 'unverified', reason: 'timestamp-too-large' }
    // Own the signed bytes across all Web Crypto awaits (including Buffer inputs).
    const sd = signedData(new Uint8Array(token))
    const tst = tstInfo(sd.eContent)
    reason = 'timestamp-imprint'
    check(digestAlgorithm(tst.imprintAlgorithm) === 'SHA-256' && digest.length === 32 && equal(tst.digest, digest))
    reason = 'timestamp-malformed'
    const si = signerInfo(sd.signer)
    reason = 'timestamp-algorithm'
    const hash = digestAlgorithm(si.digest)
    reason = 'timestamp-attributes'
    const attrs = await signingAttributes(si.attrs, sd.eContent, hash)
    reason = 'timestamp-signer'
    const signer = selectSigner(sd.certs, si.matches)
    reason = 'timestamp-ess'
    await verifyESS(attrs, signer)
    reason = 'timestamp-eku'
    check(signer.ekuCritical && signer.eku?.length === 1 && signer.eku[0] === timestampEKU)
    reason = 'timestamp-signature'
    const signed = si.attrs.raw.slice()
    signed[0] = 0x31 // RFC 5652 §5.4 preserves the original length and attribute order.
    check(await verifySignature(signer.spki, si.sigAlg, signed, si.sig, hash))
    reason = 'timestamp-future'
    check(tst.at <= now + CLOCK_SKEW)

    const nanos = (tst.at % 1_000_000_000n + 1_000_000_000n) % 1_000_000_000n
    const fraction = nanos.toString().padStart(9, '0').replace(/0+$/, '')
    const info: TimestampInfo = {
      genTime: formatTime(tst.at).replace(/\.\d{3}Z$/, (fraction ? '.' + fraction : '') + 'Z'),
      tsa: signer.name,
    }
    if (tst.accuracyNs !== undefined) info.accuracyNs = tst.accuracyNs
    if (roots === undefined) return { status: 'unverified', reason: 'timestamp-no-roots', ...info }
    reason = 'timestamp-chain'
    check(await verifyChain(signer, sd.certs, roots, tst.at))
    return { status: 'verified', ...info }
  } catch {
    return { status: 'unverified', reason }
  }
}
