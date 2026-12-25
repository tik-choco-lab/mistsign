import { describe, expect, it } from 'vitest'
import { utf8 } from './bytes.js'
import { DAY, issueDelegation, issueGrant, signRaw } from './grant.fixture.js'
import { signFile, verify } from './index.js'
import type { VerifyOptions } from './index.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { testRevocation } from './interop.fixture.js'
import interop from '../test/interop/interop.json' with { type: 'json' }

const now = Date.UTC(2026, 11, 24)
const content = utf8.encode('content')
const name = 'example.txt'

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

  it('rejects a valid grant or legacy delegation, whichever DID the verifier trusts', async () => {
    const granted = await signFile(content, leaf, { name, signedAt: now, grant: await issueGrant(root, leaf.did, now - DAY) })
    const legacy = await signRaw(content, leaf, { name, signedAt: now }, { delegation: await issueDelegation(root, leaf.did, now - DAY, now + DAY) })
    const trusted: VerifyOptions[] = [
      { expect: root.did }, { expect: leaf.did }, { signers: `team root ${root.did}` }, { signers: `team ${leaf.did}` },
    ]
    for (const signature of [granted, legacy]) for (const options of trusted) {
      const allowed = { ...options, allowLegacyDelegation: true }
      expect(await check(signature, allowed)).toMatchObject({ status: 'verified' })
      expect(await check(signature, { ...allowed, directOnly: false })).toMatchObject({ status: 'verified' })
      expect(await check(signature, { ...allowed, directOnly: true })).toMatchObject(rejected)
    }
  })

  it('does not fall back to a direct leaf signature when the grant or delegation is invalid', async () => {
    const expired = await issueDelegation(root, leaf.did, now - 90 * DAY, now - 30 * DAY)
    for (const delegation of [expired, { ...expired, v: 2 }, null, 'x']) {
      const signature = await signRaw(content, leaf, { name, signedAt: now }, { delegation })
      expect(await check(signature, { expect: leaf.did })).toMatchObject({ status: 'invalid', result: { errors: ['legacy-delegation-not-allowed'] } })
      expect(await check(signature, { allowLegacyDelegation: true, expect: leaf.did }))
        .toMatchObject({ status: 'verified', result: { delegation: { valid: false } } })
      expect(await check(signature, { directOnly: true, expect: leaf.did })).toMatchObject(rejected)
    }
    for (const grant of [await issueGrant(root, leaf.did, now - 30 * DAY), null, 'x', []]) {
      const signature = await signRaw(content, leaf, { name, signedAt: now }, { grant })
      expect(await check(signature, { expect: leaf.did })).toMatchObject({ status: 'invalid', result: { errors: ['invalid-grant'] } })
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
