import { algorithm, bitString, check, decode, fields, nullOrAbsent, oid, only, positive, uint } from './der.js'
import type { Algorithm, Der } from './der.js'

export type Hash = 'SHA-256' | 'SHA-384' | 'SHA-512'
const hashes: Readonly<Record<string, Hash>> = {
  '2.16.840.1.101.3.4.2.1': 'SHA-256',
  '2.16.840.1.101.3.4.2.2': 'SHA-384',
  '2.16.840.1.101.3.4.2.3': 'SHA-512',
}
const rsa = '1.2.840.113549.1.1.1'
const pss = '1.2.840.113549.1.1.10'
const ec = '1.2.840.10045.2.1'
const combinedRSA: Readonly<Record<string, Hash>> = {
  '1.2.840.113549.1.1.11': 'SHA-256',
  '1.2.840.113549.1.1.12': 'SHA-384',
  '1.2.840.113549.1.1.13': 'SHA-512',
}
const combinedEC: Readonly<Record<string, Hash>> = {
  '1.2.840.10045.4.3.2': 'SHA-256',
  '1.2.840.10045.4.3.3': 'SHA-384',
  '1.2.840.10045.4.3.4': 'SHA-512',
}
const curves: Readonly<Record<string, [string, number]>> = {
  '1.2.840.10045.3.1.7': ['P-256', 32], '1.3.132.0.34': ['P-384', 48], '1.3.132.0.35': ['P-521', 66],
}

export function digestAlgorithm(alg: Algorithm): Hash {
  const hash = hashes[alg.id]
  check(hash && nullOrAbsent(alg.params))
  return hash
}

export async function hashBytes(hash: Hash | 'SHA-1', data: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.digest(hash, data))
}

function pssParameters(params?: Der) {
  const [hashField, mgfField, ...optional] = fields(params, 0x30, 2, 4)
  const hash = digestAlgorithm(algorithm(only(hashField, 0xa0)))
  const mgf = algorithm(only(mgfField, 0xa1))
  check(mgf.id === '1.2.840.113549.1.1.8' && mgf.params && digestAlgorithm(algorithm(mgf.params)) === hash)
  let saltLength = 20
  if (optional[0]?.tag === 0xa2) saltLength = uint(only(optional.shift(), 0xa2))
  if (optional.length) check(uint(only(optional.shift(), 0xa3)) === 1)
  check(!optional.length)
  return { hash, saltLength }
}

function rawECDSA(der: Uint8Array<ArrayBuffer>, width: number) {
  const parts = fields(decode(der), 0x30, 2, 2)
  const raw = new Uint8Array(2 * width)
  for (const [i, part] of parts.entries()) {
    const n = positive(part)
    check(n.length > 0 && n.length <= width)
    raw.set(n, (i + 1) * width - n.length)
  }
  return raw
}

/** CMS supplies the digest separately. X.509 requires a combined algorithm. */
export async function verifySignature(spki: Der, alg: Algorithm, data: Uint8Array<ArrayBuffer>,
  signature: Uint8Array<ArrayBuffer>, cmsHash?: Hash): Promise<boolean> {
  const [keyAlg, keyBits] = fields(spki, 0x30, 2, 2)
  const publicKey = algorithm(keyAlg)
  // Go's X.509 verifier accepts an Ed25519 issuer. CMS TSA signatures are
  // independently restricted to RSA and ECDSA.
  if (!cmsHash && alg.id === '1.3.101.112') {
    check(publicKey.id === alg.id && !publicKey.params && !alg.params && bitString(keyBits).length === 32)
    const key = await crypto.subtle.importKey('spki', spki.raw, 'Ed25519', false, ['verify'])
    return crypto.subtle.verify('Ed25519', key, signature, data)
  }
  const pssParams = alg.id === pss ? pssParameters(alg.params) : undefined
  const combined = pssParams?.hash ?? combinedRSA[alg.id] ?? combinedEC[alg.id]
  const hash = combined ?? cmsHash
  check(hash && (!cmsHash || cmsHash === hash))
  check(pssParams || nullOrAbsent(alg.params))

  if (alg.id === ec || combinedEC[alg.id]) {
    check(publicKey.id === ec && publicKey.params)
    const curve = curves[oid(publicKey.params)]
    check(curve)
    const [namedCurve, width] = curve
    const point = bitString(keyBits)
    check(point[0] === 4 && point.length === 1 + 2 * width)
    const key = await crypto.subtle.importKey('spki', spki.raw, { name: 'ECDSA', namedCurve }, false, ['verify'])
    return crypto.subtle.verify({ name: 'ECDSA', hash }, key, rawECDSA(signature, width), data)
  }
  check(alg.id === rsa || alg.id === pss || combinedRSA[alg.id])
  check(publicKey.id === rsa && publicKey.params?.tag === 5 && nullOrAbsent(publicKey.params))
  const [modulus, exponent] = fields(decode(bitString(keyBits)), 0x30, 2, 2)
  const n = positive(modulus)
  const bits = n.length * 8 - (Math.clz32(n[0]) - 24)
  const e = uint(exponent)
  check(bits >= 2048 && bits <= 16384 && (n[n.length - 1] & 1) === 1)
  check(e >= 3 && e <= 0x7fffffff && e % 2 === 1)
  if (signature.length !== n.length) return false
  const name = pssParams ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5'
  const key = await crypto.subtle.importKey('spki', spki.raw, { name, hash }, false, ['verify'])
  if (pssParams) {
    const hashBytes = Number(hash.slice(4)) / 8
    // Go's X.509 parser only recognizes PSS certificate signatures with
    // digest-sized salts. CMS encodes its salt length independently.
    check(pssParams.saltLength <= Math.ceil((bits - 1) / 8) - hashBytes - 2)
    check(cmsHash || pssParams.saltLength === hashBytes)
    return crypto.subtle.verify({ name, saltLength: pssParams.saltLength }, key, signature, data)
  }
  return crypto.subtle.verify(name, key, signature, data)
}
