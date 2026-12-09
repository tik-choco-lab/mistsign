// Signatures made through MISTL (`mistl key link-mistsign` + `mistl sign`, which
// runs the mistsign CLI) and by this library with a delegation from
// `mistl key delegate` all verify as the same MISTL root DID.
// Test data only: see test/interop/README.md.
import { describe, expect, it } from 'vitest'
import { signFile, verify } from './index.js'
import { verifyDelegation } from './trust/index.js'
import type { DelegationV1 } from './trust/index.js'
import { createTestSignerFromLabel } from './testing/index.js'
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
const check = (signature: string, body: Uint8Array, expectDid?: string, now = NOW) => verify({
  signature, content: body, contentName: data.content.name,
  options: expectDid === undefined ? { now } : { expect: expectDid, now },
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
    expect((await check(sig.tcsig, content())).status).toBe('signer-unconfirmed')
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
    const signature = await signFile(content(), signer, {
      name: data.content.name, signedAt: new Date(fixture.signedAt), comment: fixture.comment,
      delegation: data.delegations.library.document as DelegationV1,
    })
    expect(new TextDecoder().decode(signature)).toBe(data.signatures.libraryDelegated.tcsig)
  })
})
