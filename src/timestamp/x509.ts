import { asnTime } from './asnTime.js'
import { nameConstraints, permitsNames, subjectAltNames } from './constraints.js'
import type { NameConstraints } from './constraints.js'
import { algorithm, bitString, bool, check, decode, equal, fields, intBytes, oid, only, tagged, uint } from './der.js'
import type { Algorithm, Der } from './der.js'
import { verifySignature } from './crypto.js'
import { subjectName } from './name.js'
import { validPolicies } from './policy.js'
import type { PolicyExtensions } from './policy.js'

export const timestampEKU = '1.3.6.1.5.5.7.3.8'
export interface Certificate extends PolicyExtensions {
  raw: Uint8Array<ArrayBuffer>
  tbs: Uint8Array<ArrayBuffer>
  issuer: Uint8Array
  subject: Uint8Array
  name: string
  serial: Uint8Array
  version: number
  spki: Der
  signatureAlgorithm: Algorithm
  signature: Uint8Array<ArrayBuffer>
  notBefore: bigint
  notAfter: bigint
  ski?: Uint8Array
  aki?: Uint8Array
  ca?: boolean
  pathLen?: number
  certSign?: boolean
  eku?: string[]
  ekuCritical?: boolean
  san?: Uint8Array
  names?: ReturnType<typeof subjectAltNames>
  constraints?: NameConstraints
  unsupportedConstraint: boolean
}

function extensions(cert: Certificate, value: Der) {
  const seen = new Set<string>()
  for (const e of fields(only(value, 0xa3))) {
    const members = fields(e, 0x30, 2, 3)
    const id = oid(members[0])
    check(!seen.has(id))
    seen.add(id)
    const critical = members.length === 3 && bool(members[1])
    const content = tagged(members[members.length - 1], 4).body
    switch (id) {
      case '2.5.29.19': {
        const [first, second] = fields(decode(content), 0x30, 0, 2)
        cert.ca = first?.tag === 1 && bool(first)
        const limit = first?.tag === 1 ? second : first
        if (limit) cert.pathLen = uint(limit)
        check(!second || first.tag === 1)
        break
      }
      case '2.5.29.15': {
        const usage = bitString(decode(content), false)
        // CheckSignatureFrom applies keyCertSign to issuing keys. The leaf
        // is authorized for timestamping by its exclusive critical EKU.
        if (usage.some(b => b !== 0)) cert.certSign = (usage[0] & 4) !== 0
        break
      }
      case '2.5.29.37':
        cert.eku = fields(decode(content)).map(oid)
        cert.ekuCritical = critical
        break
      case '2.5.29.14':
        check(!critical)
        cert.ski = tagged(decode(content), 4).body
        break
      case '2.5.29.35': {
        check(!critical)
        const [keyId] = fields(decode(content))
        if (keyId?.tag === 0x80) cert.aki = keyId.body
        break
      }
      case '2.5.29.32': {
        const policies = new Set<string>()
        for (const policy of fields(decode(content))) {
          const [id, qualifiers] = fields(policy, 0x30, 1, 2)
          const policyId = oid(id)
          check(!policies.has(policyId))
          policies.add(policyId)
          if (qualifiers) fields(qualifiers)
        }
        cert.policies = policies
        break
      }
      case '2.5.29.33':
        cert.mappings = new Map()
        for (const pair of fields(decode(content))) {
          const [issuer, subject] = fields(pair, 0x30, 2, 2).map(oid)
          const subjects = cert.mappings.get(issuer) ?? new Set<string>()
          subjects.add(subject)
          cert.mappings.set(issuer, subjects)
        }
        break
      case '2.5.29.36': {
        const parts = fields(decode(content), 0x30, 1, 2)
        let i = 0
        if (parts[i].tag === 0x80) cert.requireExplicit = uint(parts[i++], 0x80)
        if (parts[i]?.tag === 0x81) cert.inhibitMapping = uint(parts[i++], 0x81)
        check(i === parts.length)
        break
      }
      case '2.5.29.54': // inhibit anyPolicy
        cert.inhibitAny = uint(decode(content))
        break
      case '2.5.29.17':
        cert.san = content
        cert.names = subjectAltNames(decode(content))
        if (critical && !cert.names.length) cert.unsupportedConstraint = true
        break
      case '2.5.29.30':
        cert.constraints = nameConstraints(decode(content))
        if (critical && cert.constraints.unhandled) cert.unsupportedConstraint = true
        break
      case '1.3.6.1.5.5.7.1.1': // Authority Information Access
        check(!critical)
        for (const item of fields(decode(content))) {
          const [method] = fields(item, 0x30, 2, 2)
          oid(method)
        }
        break
      case '2.5.29.31': // CRLDistributionPoints. No network access.
        for (const dp of fields(decode(content))) {
          const [point] = fields(dp)
          if (point?.tag === 0xa0) tagged(only(point, 0xa0), 0xa0)
        }
        break
      default:
        if (critical) cert.unsupportedConstraint = true
    }
  }
}

export function certificate(der: Der): Certificate {
  const [tbs, outerAlg, sig] = fields(der, 0x30, 3, 3)
  const values = fields(tbs, 0x30, 6, 10)
  let i = 0
  const version = values[i].tag === 0xa0 ? uint(only(values[i++], 0xa0)) + 1 : 1
  check(version <= 3)
  const serial = intBytes(values[i++])
  check(serial[0] < 128)
  check(equal(values[i++].raw, outerAlg.raw))
  const issuer = values[i++]
  subjectName(issuer)
  const [start, end] = fields(values[i++], 0x30, 2, 2)
  const subject = values[i++]
  const spki = values[i++]
  const [keyAlg, key] = fields(spki, 0x30, 2, 2)
  algorithm(keyAlg)
  bitString(key)
  const cert: Certificate = {
    raw: der.raw, tbs: tbs.raw, version, serial, issuer: issuer.raw, subject: subject.raw,
    name: subjectName(subject), spki, signatureAlgorithm: algorithm(outerAlg), signature: bitString(sig),
    notBefore: asnTime(start), notAfter: asnTime(end), unsupportedConstraint: false,
  }
  if (version >= 2 && values[i]?.tag === 0x81) i++
  if (version >= 2 && values[i]?.tag === 0x82) i++
  if (version === 3 && values[i]) extensions(cert, values[i++])
  check(i === values.length)
  return cert
}

export type CertificateInput = string | Uint8Array
const maxRootSize = 1024 * 1024

export function parseRoots(inputs: readonly CertificateInput[]): Certificate[] {
  // An explicitly empty pool trusts zero anchors. Only omission skips chaining.
  check(inputs.length <= 1024)
  const roots: Certificate[] = []
  let total = 0
  function add(bytes: Uint8Array<ArrayBuffer>) {
    check(roots.length < 4096)
    roots.push(certificate(decode(bytes)))
  }
  for (const input of inputs) {
    check(input.length > 0 && input.length <= maxRootSize)
    total += input.length
    check(total <= 16 * maxRootSize)
    if (typeof input !== 'string' && input[0] === 0x30) {
      add(new Uint8Array(input))
      continue
    }
    const pem = typeof input === 'string' ? input : new TextDecoder().decode(input)
    const before = roots.length
    let block: string[] | undefined
    for (const line of pem.split(/\r?\n/)) {
      const s = line.trimEnd()
      if (s === '-----BEGIN CERTIFICATE-----') {
        block = []
      } else if (s === '-----END CERTIFICATE-----' && block) {
        const body = block.join('').replace(/[ \t]/g, '')
        check(body.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(body))
        add(Uint8Array.from(atob(body), c => c.charCodeAt(0)))
        block = undefined
      } else if (block) block.push(s)
    }
    check(roots.length > before)
  }
  return roots
}

/** Every candidate must lead to an exact certificate in the caller's pool. */
export async function verifyChain(leaf: Certificate, embedded: Certificate[], roots: Certificate[], at: bigint) {
  const valid = (c: Certificate) => !c.unsupportedConstraint && c.notBefore <= at && at <= c.notAfter &&
    (!c.eku?.length || c.eku.includes(timestampEKU) || c.eku.includes('2.5.29.37.0'))
  if (!valid(leaf)) return false
  if (roots.some(c => equal(c.raw, leaf.raw))) return true
  const anchors = new Set(roots)
  const issuers = [...roots, ...embedded]
  let attempts = 0
  const budget = { remaining: 250000 }
  async function walk(child: Certificate, path: Certificate[]): Promise<boolean> {
    if (path.length > 32) return false
    const parents = issuers.filter(p => equal(p.subject, child.issuer))
    // An AKI/SKI match is a hint, never an alternative to the signature.
    const priority = (p: Certificate) => !child.aki || !p.ski ? 1 : equal(child.aki, p.ski) ? 0 : 2
    parents.sort((a, b) => priority(a) - priority(b))
    for (const p of parents) {
      if (!valid(p) || path.some(c => equal(c.subject, p.subject) && equal(c.spki.raw, p.spki.raw) &&
        (c.san && p.san ? equal(c.san, p.san) : c.san === p.san))) continue
      const anchor = anchors.has(p)
      if (!p.ca && !(anchor && p.version < 3 && p.ca === undefined)) continue
      if (p.certSign === false || (p.pathLen !== undefined && path.length - 1 > p.pathLen)) continue
      check(++attempts <= 100)
      try {
        if (!await verifySignature(p.spki, child.signatureAlgorithm, child.tbs, child.signature)) continue
        const nc = p.constraints
        if (nc && path.some(c => c.names && !permitsNames(nc, c.names, budget))) continue
      } catch { continue }
      const next = [...path, p]
      if (anchor ? validPolicies(next) : await walk(p, next)) return true
    }
    return false
  }
  return walk(leaf, [leaf])
}
