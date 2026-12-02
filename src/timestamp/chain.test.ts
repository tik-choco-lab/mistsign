import { expect, it } from 'vitest'
import fixtures from '../../test/vectors/timestamp.json?raw'
import { signedData, selectSigner, signerInfo, tstInfo } from './cms.js'
import { nameConstraints, subjectAltNames } from './constraints.js'
import { decode } from './der.js'
import { validPolicies } from './policy.js'
import { parseRoots, verifyChain } from './x509.js'
import type { Certificate } from './x509.js'

const { input } = JSON.parse(fixtures).cases.find((c: { id: string }) => c.id === 'digicert')
const bytes = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0))
const sd = signedData(bytes(input.tokenBase64))
const at = tstInfo(sd.eContent).at
const leaf = selectSigner(sd.certs, signerInfo(sd.signer).matches)
const [root] = parseRoots(input.rootsBase64.map(bytes))

it('requires a valid certificate-signing path through a caller-supplied anchor at genTime', async () => {
  const withRoot = (change: Partial<Certificate>) => verifyChain(leaf, sd.certs, [{ ...root, ...change }], at)
  expect(await withRoot({ notBefore: at, notAfter: at })).toBe(true)
  for (const change of [
    { ca: false }, { certSign: false }, { pathLen: 0 }, { unsupportedConstraint: true },
    { notBefore: at + 1n }, { notAfter: at - 1n }, { eku: ['1.3.6.1.5.5.7.3.3'] },
    { spki: leaf.spki }, { subject: leaf.subject },
  ]) expect(await withRoot(change)).toBe(false)
  expect(await verifyChain(leaf, sd.certs, [], at)).toBe(false)
  expect(await verifyChain(leaf, sd.certs, [{ ...root, spki: leaf.spki }, root], at)).toBe(true)
})

// Short-form DER suffices for these DNS names and extension values.
function tlv(tag: number, ...parts: Uint8Array[]) {
  const body = parts.flatMap(p => [...p])
  return Uint8Array.of(tag, body.length, ...body)
}
const dns = (s: string) => tlv(0x82, new TextEncoder().encode(s))
it('applies CA name constraints to SANs on the path, including wildcard exclusions', async () => {
  const constraints = nameConstraints(decode(tlv(0x30,
    tlv(0xa0, tlv(0x30, dns('.example.org'))), tlv(0xa1, tlv(0x30, dns('blocked.example.org'))))))
  for (const [name, expected] of [
    ['tsa.example.org', true], ['example.org', false], ['other.org', false],
    ['blocked.example.org', false], ['*.example.org', false],
  ] as const) {
    const names = subjectAltNames(decode(tlv(0x30, dns(name))))
    expect(await verifyChain({ ...leaf, names }, sd.certs, [{ ...root, constraints }], at), name).toBe(expected)
  }
})

it('requires an unbroken policy path when an intermediate requires explicit policy', () => {
  const issuer = { ...root, policies: new Set(['1.2.3']), requireExplicit: 0 }
  const signer = { ...leaf, policies: new Set(['1.2.4']) }
  expect(validPolicies([signer, issuer, root])).toBe(false)
  expect(validPolicies([{ ...signer, policies: new Set(['1.2.3']) }, issuer, root])).toBe(true)
  expect(validPolicies([signer, { ...issuer, mappings: new Map([['1.2.3', new Set(['1.2.4'])]]) }, root])).toBe(true)
  expect(validPolicies([{ ...signer, policies: new Set(['2.5.29.32.0']) }, { ...issuer, inhibitAny: 0 }, root])).toBe(false)
})
