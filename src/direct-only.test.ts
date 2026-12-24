import { describe, expect, it } from 'vitest'
import { base64url, utf8 } from './bytes.js'
import { canonicalJson, parseStrictJson, signFile, verify } from './index.js'
import type { DidSigner, VerifyOptions } from './index.js'
import type { DelegationV1 } from './trust/index.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { testRevocation } from './interop.fixture.js'
import interop from '../test/interop/interop.json' with { type: 'json' }

const DAY = 86_400_000
const now = Date.UTC(2026, 11, 24)
const content = utf8.encode('content')
const name = 'example.txt'

/** Signs the document as is, so an invalid delegation can be attached (signFile refuses to). */
async function signRaw(signer: DidSigner, fields: Record<string, unknown>): Promise<string> {
  const plain = parseStrictJson(await signFile(content, signer, { name, signedAt: now })) as Record<string, unknown>
  const { signature: _, ...unsigned } = { ...plain, ...fields }
  return JSON.stringify({ ...unsigned, signature: base64url(await signer.sign(utf8.encode(canonicalJson(unsigned)))) })
}
async function delegate(root: DidSigner, leaf: DidSigner, iat: number, exp: number): Promise<DelegationV1> {
  const unsigned = { v: 1 as const, root: root.did, leaf: leaf.did, iat: new Date(iat).toISOString(), exp: new Date(exp).toISOString() }
  return { ...unsigned, sig: base64url(await root.sign(utf8.encode(canonicalJson(unsigned)))) }
}
const check = (signature: string | Uint8Array, options: VerifyOptions = {}) =>
  verify({ signature, content, contentName: name, options: { now, ...options } })
const rejected = { status: 'invalid', exitCode: 2, result: { valid: false, errors: ['delegation-not-allowed'] } }

// Same decisions as `mistsign verify --direct-only` (tc-sign internal/sign/direct_only_test.go).
describe('verify directOnly', async () => {
  const root = await createTestSignerFromLabel('direct-only-root')
  const leaf = await createTestSignerFromLabel('direct-only-leaf')

  it('accepts a signature made by the root key itself', async () => {
    const signature = await signFile(content, root, { name, signedAt: now })
    expect(await check(signature, { directOnly: true, expect: root.did })).toMatchObject({ status: 'verified' })
  })

  it('rejects a valid delegation, whichever DID the verifier trusts', async () => {
    const signature = await signFile(content, leaf, { name, signedAt: now, delegation: await delegate(root, leaf, now - DAY, now + DAY) })
    const trusted: VerifyOptions[] = [
      { expect: root.did }, { expect: leaf.did }, { signers: `team root ${root.did}` }, { signers: `team ${leaf.did}` },
    ]
    for (const options of trusted) {
      expect(await check(signature, options)).toMatchObject({ status: 'verified' })
      expect(await check(signature, { ...options, directOnly: false })).toMatchObject({ status: 'verified' })
      expect(await check(signature, { ...options, directOnly: true })).toMatchObject(rejected)
    }
  })

  it('does not fall back to a direct leaf signature when the delegation is invalid', async () => {
    const expired = await delegate(root, leaf, now - 90 * DAY, now - 30 * DAY)
    for (const delegation of [expired, { ...expired, v: 2 }, null, 'x']) {
      const signature = await signRaw(leaf, { delegation })
      expect(await check(signature, { expect: leaf.did })).toMatchObject({ status: 'verified', result: { delegation: { valid: false } } })
      expect(await check(signature, { directOnly: true, expect: leaf.did })).toMatchObject(rejected)
    }
  })

  it('reports an applicable revocation before the delegation', async () => {
    const { mistlRoot, cliLeaf } = interop.keys
    const revocation = await testRevocation(mistlRoot.seedLabel, cliLeaf.did)
    const outcome = await verify({
      signature: interop.signatures.cliDelegated.tcsig, content: utf8.encode(interop.content.text), contentName: interop.content.name,
      options: { now: Date.UTC(2026, 11, 10), directOnly: true, revocations: [revocation.text] },
    })
    expect(outcome).toMatchObject({ status: 'invalid', result: { errors: ['revoked-without-timestamp'] } })
  })
})
