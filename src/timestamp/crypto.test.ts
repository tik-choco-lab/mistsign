import { describe, expect, it } from 'vitest'
import { verifySignature } from './crypto.js'
import type { Hash } from './crypto.js'
import { decode } from './der.js'

const data = Uint8Array.of(3, 1, 6, 1)
function tlv(tag: number, ...parts: Uint8Array[]) {
  const length = parts.reduce((n, p) => n + p.length, 0)
  // All test values have at most a one-byte long-form length.
  const header = length < 128 ? [tag, length] : [tag, 0x81, length]
  return Uint8Array.from([...header, ...parts.flatMap(b => [...b])])
}
function ecdsaInteger(raw: Uint8Array) {
  const first = raw.findIndex(b => b !== 0)
  const n = raw.subarray(first)
  return tlv(2, n[0] >= 128 ? Uint8Array.of(0) : new Uint8Array(), n)
}

describe('timestamp signature algorithms', () => {
  it.each([
    ['P-256', 'SHA-256', '1.2.840.10045.4.3.2'],
    ['P-384', 'SHA-384', '1.2.840.10045.4.3.3'],
    ['P-521', 'SHA-512', '1.2.840.10045.4.3.4'],
  ] as const)('%s / %s uses fixed-width r and s', async (namedCurve, hash, id) => {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve }, true, ['sign', 'verify'])
    const spki = decode(new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey)))
    const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash }, keys.privateKey, data))
    const signature = tlv(0x30, ecdsaInteger(raw.subarray(0, raw.length / 2)), ecdsaInteger(raw.subarray(raw.length / 2)))
    expect(await verifySignature(spki, { id }, data, signature, hash)).toBe(true)
    expect(await verifySignature(spki, { id: '1.2.840.10045.2.1' }, data, signature, hash)).toBe(true)
    await expect(verifySignature(spki, { id }, data, signature, hash === 'SHA-512' ? 'SHA-384' : 'SHA-512')).rejects.toThrow()
    expect(await verifySignature(spki, { id }, new Uint8Array(), signature, hash)).toBe(false)
  })

  it.each(['SHA-256', 'SHA-384', 'SHA-512'] as const)('checks RSA-PSS parameters for %s', async hash => {
    const keys = await crypto.subtle.generateKey({
      name: 'RSA-PSS', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash,
    }, true, ['sign', 'verify'])
    const spki = decode(new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey)))
    const algId = (hash: Hash) => tlv(0x30, tlv(6, Uint8Array.of(0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2,
      ['SHA-256', 'SHA-384', 'SHA-512'].indexOf(hash) + 1)))
    const pss = (mgfHash: Hash, salt: number) => ({
      id: '1.2.840.113549.1.1.10', params: decode(tlv(0x30, tlv(0xa0, algId(hash)),
        tlv(0xa1, tlv(0x30, tlv(6, Uint8Array.of(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 8)), algId(mgfHash))),
        tlv(0xa2, tlv(2, Uint8Array.of(salt))))),
    })
    const saltLength = 17
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'RSA-PSS', saltLength }, keys.privateKey, data))
    expect(await verifySignature(spki, pss(hash, saltLength), data, sig, hash)).toBe(true)
    expect(await verifySignature(spki, pss(hash, 16), data, sig, hash)).toBe(false)
    await expect(verifySignature(spki, pss(hash === 'SHA-256' ? 'SHA-384' : 'SHA-256', saltLength), data, sig, hash)).rejects.toThrow()
  })

  it('refuses weak RSA and Ed25519 CMS signatures even when mathematically correct', async () => {
    const keys = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024,
      publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' }, true, ['sign', 'verify'])
    const spki = decode(new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey)))
    const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', keys.privateKey, data))
    await expect(verifySignature(spki, { id: '1.2.840.113549.1.1.11' }, data, sig, 'SHA-256')).rejects.toThrow()
    const ed = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const edSpki = decode(new Uint8Array(await crypto.subtle.exportKey('spki', ed.publicKey)))
    const edSig = new Uint8Array(await crypto.subtle.sign('Ed25519', ed.privateKey, data))
    await expect(verifySignature(edSpki, { id: '1.3.101.112' }, data, edSig, 'SHA-512')).rejects.toThrow()
    expect(await verifySignature(edSpki, { id: '1.3.101.112' }, data, edSig)).toBe(true)
  })
})
