import { describe, expect, it } from 'vitest'
import vectors from '../test/didkey/weak-keys.json' with { type: 'json' }
import { AgreementError, createProposal } from './agreement/index.js'
import { base64url, hex, sha256, utf8 } from './bytes.js'
import { canonicalJson, didKeyFromEd25519PublicKey, ed25519PublicKeyFromDidKey, isEd25519DidKey,
  signFile, signingPayload, timestampDigest, verify } from './index.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { parseAllowedSigners, verifyDelegation, verifyRevocation } from './trust/index.js'

const fromHex = (value: string) => Uint8Array.from(value.match(/../g)!, b => parseInt(b, 16))
const now = Date.parse('2026-01-02T00:00:00.000Z')

describe('weak Ed25519 did:key', () => {
  for (const { id, input, expected } of vectors.cases) {
    it(id, () => {
      // The encoder is a plain codec, so every vector is a well-formed did:key string.
      expect(didKeyFromEd25519PublicKey(fromHex(input.publicKeyHex))).toBe(input.did)
      expect(isEd25519DidKey(input.did)).toBe(expected.valid)
      if (expected.valid) expect(hex(ed25519PublicKeyFromDidKey(input.did))).toBe(input.publicKeyHex)
      else expect(() => ed25519PublicKeyFromDidKey(input.did)).toThrow('invalid-did')
    })
  }

  // For the identity key, R = identity and S = 0 satisfies the verification equation for any message.
  const weak = vectors.cases.find(c => c.id === 'order-1-1')!.input.did
  const constant = new Uint8Array(64)
  constant[0] = 1
  const weakSigner = { did: weak, sign: async () => constant.slice() }

  it('is rejected as a file signer', async () => {
    const content = utf8.encode('any content')
    const wire = { type: 'tc-sign:signature', v: 1, fromId: weak, signedAt: '2026-01-01T00:00:00.000Z',
      file: { name: 'a.txt', size: content.length, sha256: hex(await sha256(content)) }, signature: base64url(constant) }
    const signature = canonicalJson(wire)
    const outcome = await verify({ signature, content, contentName: 'a.txt', options: { now, expect: weak } })
    expect(outcome).toMatchObject({ status: 'invalid', exitCode: 2, result: { valid: false, errors: ['invalid-did'] } })
    await expect(timestampDigest(signature)).rejects.toThrow('invalid-did')
    await expect(signFile(content, weakSigner, { name: 'a.txt', signedAt: now })).rejects.toThrow('invalid-did')
  })

  it('is rejected as a delegation root, revocation issuer, allowed signer and agreement party', async () => {
    const leaf = await createTestSignerFromLabel('mistsign-vector/alice')
    const delegation = { v: 1, root: weak, leaf: leaf.did, iat: '2026-01-01T00:00:00.000Z',
      exp: '2026-02-01T00:00:00.000Z', sig: base64url(constant) }
    expect(await verifyDelegation(delegation, { now })).toBe(false)
    const revocation = { type: 'tc-sign:revocation', v: 1, fromId: weak, issuedAt: '2026-01-01T00:00:00.000Z',
      revoked: [{ leaf: leaf.did, revokedAt: '2026-01-01T00:00:00.000Z' }] }
    expect(signingPayload(revocation).length).toBeGreaterThan(0)
    expect(await verifyRevocation(canonicalJson({ ...revocation, signature: base64url(constant) }))).toBe(false)
    expect(() => parseAllowedSigners(`"Weak" ${weak}\n`)).toThrow('invalid-signers')
    const other = await createTestSignerFromLabel('mistsign-vector/bob')
    const proposal = (did: string) => createProposal({ purpose: 'org.example:test', createdAt: '2026-01-01T00:00:00.000Z',
      subjects: [], terms: { mode: 'inline', mediaType: 'text/plain', text: 'x' }, parties: [{ did, role: 'signer' }, { did: other.did, role: 'signer' }],
      formation: { mode: 'all' }, timePolicy: 'self-declared-ok' })
    expect(() => proposal(leaf.did)).not.toThrow()
    expect(() => proposal(weak)).toThrow(AgreementError)
  })
})
