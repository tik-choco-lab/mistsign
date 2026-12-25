// Signatures made through MISTL (`mistl key link-mistsign` + `mistl sign`, which
// runs the mistsign CLI) and by this library with a delegation from
// `mistl key delegate` all verify as the same MISTL root DID.
// They carry the legacy DelegationV1, so verifying them needs `allowLegacyDelegation`.
// Test data only: see test/interop/README.md.
import { describe, expect, it } from 'vitest'
import { verify } from './index.js'
import { prettyJson } from './json.js'
import { verifyDelegation, verifyRevocation } from './trust/index.js'
import type { DelegationV1 } from './trust/index.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { signRaw } from './grant.fixture.js'
import { REVOKED_AT, testRevocation } from './interop.fixture.js'
import data from '../test/interop/interop.json' with { type: 'json' }

const keys = data.keys
const ROOT = keys.mistlRoot.did
// An unrelated DID (the did:key spec example).
const UNRELATED = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
// Inside both delegation periods (2026-12-09T13:34Z .. 2027-02-07T13:34Z).
const NOW = new Date('2026-12-10T00:00:00Z')
const utf8 = (value: string) => new TextEncoder().encode(value)
const content = () => utf8(data.content.text)
const signatures = Object.entries(data.signatures)
const check = (signature: string, body: Uint8Array, expectDid?: string, now = NOW, revocations?: string[]) => verify({
  signature, content: body, contentName: data.content.name,
  options: { now, allowLegacyDelegation: true, ...expectDid === undefined ? {} : { expect: expectDid }, ...revocations ? { revocations } : {} },
})

describe('interop with MISTL and the mistsign CLI', () => {
  it('test keys are derived from their public labels', async () => {
    for (const key of Object.values(keys)) {
      expect((await createTestSignerFromLabel(key.seedLabel)).did).toBe(key.did)
    }
  })

  it('mistl key delegate output is a valid DelegationV1', async () => {
    const delegation = data.delegations.library.document as DelegationV1
    expect(delegation).toMatchObject({ root: ROOT, leaf: keys.libraryLeaf.did })
    expect(await verifyDelegation(delegation, { now: NOW })).toBe(true)
  })

  it.each(signatures)('%s verifies as the MISTL root and names its leaf', async (_id, sig) => {
    const outcome = await check(sig.tcsig, content(), ROOT)
    expect(outcome.status).toBe('verified')
    if (outcome.status === 'error') return
    const leaf = keys[sig.leaf as keyof typeof keys].did
    expect(outcome.result.signer).toMatchObject({ id: ROOT, leaf, root: ROOT, delegated: true })
    expect(outcome.result.identity).toEqual({ checked: true, by: ['expect'] })
    expect(outcome.result.notices).toEqual(['legacy-delegation'])
    expect((await check(sig.tcsig, content())).status).toBe('signer-unconfirmed')
    expect(await verify({ signature: sig.tcsig, content: content(), contentName: data.content.name, options: { now: NOW, expect: ROOT } }))
      .toMatchObject({ status: 'invalid', result: { errors: ['legacy-delegation-not-allowed'] } })
  })

  it.each(signatures)('%s rejects altered content and another expected DID', async (_id, sig) => {
    expect((await check(sig.tcsig, utf8('hello interoP\n'), ROOT)).status).toBe('invalid')
    expect((await check(sig.tcsig, content(), UNRELATED)).status).toBe('invalid')
  })

  it('judges a delegation at the self-declared signedAt, not at verification time', async () => {
    const outcome = await check(data.signatures.cliDelegated.tcsig, content(), ROOT, new Date('2027-03-01T00:00:00Z'))
    // Only a verified timestamp or a revocation can say otherwise.
    expect(outcome.status).toBe('verified')
  })

  it('reproduces the library signature byte for byte', async () => {
    const signer = await createTestSignerFromLabel(keys.libraryLeaf.seedLabel)
    const fixture = JSON.parse(data.signatures.libraryDelegated.tcsig) as { signedAt: string; comment: string }
    const signature = await signRaw(content(), signer, {
      name: data.content.name, signedAt: new Date(fixture.signedAt), comment: fixture.comment,
    }, { delegation: data.delegations.library.document })
    expect(signature).toBe(data.signatures.libraryDelegated.tcsig)
  })

  describe('revocation by the MISTL root', () => {
    it('rejects the revoked leaf without a verified timestamp and keeps other leaves', async () => {
      const doc = (await testRevocation(keys.mistlRoot.seedLabel, keys.cliLeaf.did)).text
      expect(await verifyRevocation(doc)).toBe(true)
      const revoked = await check(data.signatures.cliDelegated.tcsig, content(), ROOT, NOW, [doc])
      expect(revoked.status).toBe('invalid')
      if (revoked.status !== 'invalid') return
      expect(revoked.result.errors).toEqual(['revoked-without-timestamp'])
      expect(revoked.result.revocation).toMatchObject({ issuer: ROOT, revokedAt: REVOKED_AT, beforeRevocation: false })
      expect((await check(data.signatures.libraryDelegated.tcsig, content(), ROOT, NOW, [doc])).status).toBe('verified')
    })

    it('treats a revocation from another issuer as a notice only', async () => {
      const doc = (await testRevocation('mistsign interop unrelated issuer', keys.cliLeaf.did)).text
      const outcome = await check(data.signatures.cliDelegated.tcsig, content(), ROOT, NOW, [doc])
      expect(outcome.status).toBe('verified')
      if (outcome.status === 'error') return
      expect(outcome.result.revocation).toBeUndefined()
      expect(outcome.result.revocationNotices).toHaveLength(1)
    })

    it('applies the earliest root revocation across documents and keeps it in a newer cumulative one', async () => {
      const later = '2026-12-09T15:00:00.000Z'
      const first = (await testRevocation(keys.mistlRoot.seedLabel, keys.cliLeaf.did)).text
      // The newer document keeps the earlier entry and adds another leaf, as `mistl key revoke` does.
      const cumulative = (await testRevocation(keys.mistlRoot.seedLabel, [
        { leaf: keys.cliLeaf.did, revokedAt: REVOKED_AT },
        { leaf: keys.libraryLeaf.did, revokedAt: later },
      ], later)).text
      // A conflicting document with a later time for the same leaf does not move the revocation.
      const conflicting = (await testRevocation(keys.mistlRoot.seedLabel, [{ leaf: keys.cliLeaf.did, revokedAt: later }], later)).text
      for (const docs of [[cumulative], [first, cumulative], [conflicting, first]]) {
        const outcome = await check(data.signatures.cliDelegated.tcsig, content(), ROOT, NOW, docs)
        expect(outcome.status).toBe('invalid')
        if (outcome.status !== 'invalid') continue
        expect(outcome.result.revocation).toMatchObject({ issuer: ROOT, revokedAt: REVOKED_AT })
      }
      expect((await check(data.signatures.libraryDelegated.tcsig, content(), ROOT, NOW, [first])).status).toBe('verified')
      expect((await check(data.signatures.libraryDelegated.tcsig, content(), ROOT, NOW, [cumulative])).status).toBe('invalid')
    })

    it('verifies after dropping documents that fail verifyRevocation', async () => {
      const good = (await testRevocation(keys.mistlRoot.seedLabel, keys.cliLeaf.did)).text
      const fetched = ['{"type":"tc-sign:revocation","v":1}', good]
      expect((await check(data.signatures.cliDelegated.tcsig, content(), ROOT, NOW, fetched)).status).toBe('error')
      const kept: string[] = []
      for (const doc of fetched) if (await verifyRevocation(doc)) kept.push(doc)
      expect(kept).toEqual([good])
      expect((await check(data.signatures.cliDelegated.tcsig, content(), ROOT, NOW, kept)).status).toBe('invalid')
    })

    it('rejects a tampered revocation document', async () => {
      const { wire } = await testRevocation(keys.mistlRoot.seedLabel, keys.cliLeaf.did)
      const tampered = { ...wire, revoked: [{ leaf: keys.libraryLeaf.did, revokedAt: REVOKED_AT }] }
      expect(await verifyRevocation(prettyJson(tampered))).toBe(false)
      const outcome = await check(data.signatures.libraryDelegated.tcsig, content(), ROOT, NOW, [prettyJson(tampered)])
      expect(outcome).toMatchObject({ status: 'error', diagnostic: 'invalid-revocation' })
    })
  })
})

// Artifacts from a real `mistl key revoke`: the daemon signs with the root key,
// which never leaves MISTL. See interop.json `mistlRevoke`.
describe('revocation issued by mistl key revoke', () => {
  const real = data.mistlRevoke
  const docs = real.revocations
  const body = () => utf8(real.content.text)
  const run = (revocations?: string[], target = body()) => verify({
    signature: real.tcsig, content: target, contentName: real.content.name,
    options: { now: NOW, allowLegacyDelegation: true, expect: real.root, ...revocations ? { revocations } : {} },
  })

  it('passes verifyRevocation and carries earlier entries into the newer document', async () => {
    for (const doc of Object.values(docs)) expect(await verifyRevocation(doc.text)).toBe(true)
    const first = JSON.parse(docs.first.text) as { fromId: string; revoked: unknown[] }
    const cumulative = JSON.parse(docs.cumulative.text) as { fromId: string; revoked: unknown[] }
    expect(first.fromId).toBe(real.root)
    expect(cumulative.fromId).toBe(real.root)
    expect(cumulative.revoked).toContainEqual(first.revoked[0])
    expect(cumulative.revoked).toHaveLength(2)
  })

  it('verifies the delegated signature before the revocation is applied', async () => {
    const outcome = await run()
    expect(outcome.status).toBe('verified')
    if (outcome.status === 'error') return
    expect(outcome.result.signer).toMatchObject({ id: real.root, leaf: real.leaf, delegated: true })
    expect((await run(undefined, utf8('report bodY\n'))).status).toBe('invalid')
  })

  it.each(Object.keys(docs))('rejects the revoked leaf with the %s document', async (name) => {
    const outcome = await run([docs[name as keyof typeof docs].text])
    expect(outcome.status).toBe('invalid')
    if (outcome.status !== 'invalid') return
    expect(outcome.result.errors).toEqual(['revoked-without-timestamp'])
    expect(outcome.result.revocation).toMatchObject({
      issuer: real.root, revokedAt: '2026-01-01T00:00:00.000Z', beforeRevocation: false,
    })
  })

  it('does not let the MISTL test root revoke this root\'s leaf', async () => {
    const other = (await testRevocation(keys.mistlRoot.seedLabel, real.leaf)).text
    const outcome = await run([other])
    expect(outcome.status).toBe('verified')
    if (outcome.status === 'error') return
    expect(outcome.result.revocationNotices).toHaveLength(1)
  })

  it('rejects a mistl revocation document whose entries were edited', async () => {
    const edited = JSON.parse(docs.cumulative.text) as { revoked: unknown[] }
    edited.revoked = edited.revoked.slice(1)
    expect(await verifyRevocation(JSON.stringify(edited))).toBe(false)
    expect(await run([JSON.stringify(edited)])).toMatchObject({ status: 'error', diagnostic: 'invalid-revocation' })
  })
})
