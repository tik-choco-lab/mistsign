import { asnTime } from './asnTime.js'
import { digestAlgorithm, hashBytes } from './crypto.js'
import type { Hash } from './crypto.js'
import { algorithm, bool, check, decode, equal, fields, intBytes, oid, only, tagged, uint } from './der.js'
import type { Der } from './der.js'
import { certificate } from './x509.js'
import type { Certificate } from './x509.js'

const tstInfoOID = '1.2.840.113549.1.9.16.1.4'
const contentType = '1.2.840.113549.1.9.3'
const messageDigest = '1.2.840.113549.1.9.4'
const essV1 = '1.2.840.113549.1.9.16.2.12'
const essV2 = '1.2.840.113549.1.9.16.2.47'

export function signedData(token: Uint8Array<ArrayBuffer>) {
  const [type, content] = fields(decode(token), 0x30, 2, 2)
  check(oid(type) === '1.2.840.113549.1.7.2')
  const [version, algorithms, encap, ...rest] = fields(only(content, 0xa0), 0x30, 4, 6)
  uint(version)
  tagged(algorithms, 0x31)
  const [eType, wrapper] = fields(encap, 0x30, 2, 2)
  check(oid(eType) === tstInfoOID)
  const eContent = tagged(only(wrapper, 0xa0), 4).body
  const certs = rest[0]?.tag === 0xa0 ? rest.shift()!.children.filter(c => c.tag === 0x30).map(certificate) : []
  if (rest[0]?.tag === 0xa1) rest.shift() // CRLs
  check(rest.length === 1)
  return { eContent, certs, signer: only(rest[0], 0x31) }
}

function accuracy(value: Der) {
  const parts = fields(value, 0x30, 0, 3)
  let ns = 0n
  let i = 0
  if (parts[i]?.tag === 2) ns = BigInt(uint(parts[i++])) * 1_000_000_000n
  for (const tag of [0x80, 0x81]) {
    if (parts[i]?.tag === tag) {
      const n = uint(parts[i++], tag)
      check(n <= 999)
      ns += BigInt(n) * (tag === 0x80 ? 1_000_000n : 1000n)
    }
  }
  check(i === parts.length && ns <= 0x7fffffffffffffffn)
  return ns
}

export function tstInfo(bytes: Uint8Array<ArrayBuffer>) {
  const [version, policy, imprint, serial, time, ...optional] = fields(decode(bytes), 0x30, 5, 10)
  check(uint(version) === 1)
  oid(policy)
  const [hashAlgorithm, digest] = fields(imprint, 0x30, 2, 2)
  intBytes(serial)
  const at = asnTime(time, true)
  let i = 0
  const accuracyNs = optional[i]?.tag === 0x30 ? accuracy(optional[i++]) : undefined
  if (optional[i]?.tag === 1) bool(optional[i++])
  if (optional[i]?.tag === 2) intBytes(optional[i++])
  if (optional[i]?.tag === 0xa0) i++
  if (optional[i]?.tag === 0xa1) i++
  check(i === optional.length)
  return { at, accuracyNs, imprintAlgorithm: algorithm(hashAlgorithm), digest: tagged(digest, 4).body }
}

export function signerInfo(value: Der) {
  const [version, sid, digest, attrs, sigAlg, sig, unsigned] = fields(value, 0x30, 6, 7)
  uint(version)
  let matches: (cert: Certificate) => boolean
  if (sid.tag === 0x80) {
    check(sid.body.length > 0)
    matches = c => c.ski !== undefined && equal(c.ski, sid.body)
  } else {
    const [issuer, id] = fields(sid, 0x30, 2, 2)
    const serial = intBytes(id)
    matches = c => equal(c.serial, serial) && equal(c.issuer, issuer.raw)
  }
  if (unsigned) tagged(unsigned, 0xa1)
  return { matches, digest: algorithm(digest), attrs: tagged(attrs, 0xa0), sigAlg: algorithm(sigAlg), sig: tagged(sig, 4).body }
}

export async function signingAttributes(attrs: Der, eContent: Uint8Array<ArrayBuffer>, hash: Hash) {
  const seen = new Map<string, Der>()
  const attributes = attrs.children.map(attr => {
    const [type, set] = fields(attr, 0x30, 2, 2)
    return { id: oid(type), set: tagged(set, 0x31) }
  })
  for (const { id, set } of attributes) {
    if (![contentType, messageDigest, essV1, essV2].includes(id)) continue
    check(!seen.has(id))
    const single = only(set, 0x31)
    seen.set(id, single)
    if (id === contentType) check(oid(single) === tstInfoOID)
    if (id === messageDigest) check(equal(tagged(single, 4).body, await hashBytes(hash, eContent)))
  }
  check(seen.has(contentType) && seen.has(messageDigest) && (seen.has(essV1) || seen.has(essV2)))
  return { v1: seen.get(essV1), v2: seen.get(essV2) }
}

export function selectSigner(certs: Certificate[], matches: (c: Certificate) => boolean) {
  const candidates = certs.filter(matches)
  check(candidates.length && candidates.every(c => equal(c.raw, candidates[0].raw)))
  return candidates[0]
}

async function essCertificate(attr: Der, cert: Certificate, v2: boolean) {
  const [ids, policies] = fields(attr, 0x30, 1, 2)
  if (policies) fields(policies)
  const parts = fields(fields(ids, 0x30, 1)[0], 0x30, 1, v2 ? 3 : 2)
  let i = 0
  let hash: Hash | 'SHA-1' = v2 ? 'SHA-256' : 'SHA-1'
  if (v2 && parts[i].tag === 0x30) hash = digestAlgorithm(algorithm(parts[i++]))
  check(equal(tagged(parts[i++], 4).body, await hashBytes(hash, cert.raw)))
  if (parts[i]) {
    const [issuer, serial] = fields(parts[i++], 0x30, 2, 2)
    check(equal(intBytes(serial), cert.serial))
    const names = fields(issuer).filter(v => v.tag === 0xa4)
    check(names.length && names.every(v => equal(v.body, cert.issuer)))
  }
  check(i === parts.length)
}

export async function verifyESS(attrs: { v1?: Der; v2?: Der }, cert: Certificate) {
  if (attrs.v1) await essCertificate(attrs.v1, cert, false)
  if (attrs.v2) await essCertificate(attrs.v2, cert, true)
}
