import { describe, expect, it } from 'vitest'
import fixture from '../test/auth/file-sign.json' with { type: 'json' }
import { createBundle, createProposal, decisionId, signDecision, verifyAgreement } from './agreement/index.js'
import { utf8 } from './bytes.js'
import { DAY, didHash, issueDelegation, issueGrant, issueState, signRaw } from './grant.fixture.js'
import { canonicalJson, parseStrictJson, signFile, verify } from './index.js'
import type { SignOptions, VerifyOptions } from './index.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { parseGrant, parseState, stateDigest } from './trust/index.js'

const bytes = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0))
describe('file-sign vectors', () => {
  type Input = Omit<VerifyOptions, 'now'> & { signature: string; file: { name: string; dataBase64: string }; nowMs: number
    timestampBase64?: string; rootsBase64?: string[] }
  type Expected = { status: string; exitCode: number; errors?: string[]; notices?: string[]; signer?: object; grant?: object; delegation?: object; diagnostic?: string }
  for (const { id, input, expected } of fixture.cases as { id: string; input: Input; expected: Expected }[]) {
    it(id, async () => {
      const { signature, file, nowMs, timestampBase64, rootsBase64, ...options } = input
      const outcome = await verify({ signature, content: bytes(file.dataBase64), contentName: file.name, options: { ...options, now: nowMs,
        timestamp: timestampBase64 === undefined ? undefined : bytes(timestampBase64), tsaRoots: rootsBase64?.map(bytes) } })
      const { status, exitCode, diagnostic, ...rest } = expected
      expect(outcome).toMatchObject({ status, exitCode, ...(diagnostic ? { diagnostic } : { result: rest }) })
      if ('result' in outcome) {
        expect(outcome.result.grant).toEqual(expected.grant)
        expect(outcome.result.delegation).toEqual(expected.delegation)
      }
    })
  }
})

const now = Date.UTC(2026, 11, 24)
const content = utf8.encode('contract')
const options: SignOptions = { name: 'c.txt', signedAt: now }
const root = await createTestSignerFromLabel('grant-root')
const leaf = await createTestSignerFromLabel('grant-leaf')
const other = await createTestSignerFromLabel('grant-other')
const check = (signature: string | Uint8Array, more: VerifyOptions = {}) =>
  verify({ signature, content, contentName: 'c.txt', options: { now, expect: root.did, ...more } })

describe('signFile with a grant', () => {
  it('signs as the person and keeps the grant unchanged', async () => {
    const grant = await issueGrant(root, leaf.did, now - DAY)
    const signature = await signFile(content, leaf, { ...options, grant })
    expect(canonicalJson((parseStrictJson(signature) as Record<string, unknown>).grant)).toBe(canonicalJson(grant))
    expect(await check(signature)).toMatchObject({ status: 'verified', result: { signer: { id: root.did, leaf: leaf.did, delegated: true } } })
    expect(await check(signature, { states: [await issueState(root, [leaf.did], now)] })).toMatchObject({ result: { notices: [] } })
  })

  it('refuses a grant that verifiers would reject, before calling the signer', async () => {
    const signer = { did: leaf.did, sign: async () => { throw new Error('called') } }
    for (const grant of [
      await issueGrant(root, leaf.did, now, { use: 'chat', act: ['post'] }), await issueGrant(root, other.did, now),
      await issueGrant(root, leaf.did, now - 8 * DAY), { ...await issueGrant(root, leaf.did, now), res: 'x' },
    ]) await expect(signFile(content, signer, { ...options, grant })).rejects.toMatchObject({ code: 'invalid-grant' })
  })

  it('does not issue legacy delegations, or silently sign without them', async () => {
    const delegation = await issueDelegation(root, leaf.did, now - DAY, now + DAY)
    await expect(signFile(content, leaf, { ...options, delegation } as unknown as SignOptions))
      .rejects.toMatchObject({ code: 'legacy-delegation-not-allowed' })
  })
})

describe('a key delegated for chat', async () => {
  const chat = await issueGrant(root, leaf.did, now - DAY, { use: 'chat', act: ['post'] })
  const legacy = await issueDelegation(root, leaf.did, now - DAY, now + 59 * DAY)

  it('cannot sign files as the person', async () => {
    expect(await check(await signRaw(content, leaf, options, { grant: chat })))
      .toMatchObject({ status: 'invalid', result: { errors: ['invalid-grant'], grant: { reason: 'purpose' } } })
    expect(await check(await signRaw(content, leaf, options, { delegation: legacy })))
      .toMatchObject({ status: 'invalid', result: { errors: ['legacy-delegation-not-allowed'] } })
  })

  it('cannot accept an agreement as the person', async () => {
    const proposal = createProposal({ purpose: 'mistsign:approval', createdAt: new Date(now - 1000).toISOString(), subjects: [],
      terms: { mode: 'inline', mediaType: 'text/plain', text: 'pay' }, formation: { mode: 'all' }, timePolicy: 'self-declared-ok',
      parties: [{ did: other.did, role: 'a' }, { did: root.did, role: 'b' }] })
    const state = await issueState(root, [leaf.did], now)
    const accept = (grant: typeof chat) => signDecision(proposal, 'accept', leaf, { signedAt: now, grant, state })
    await expect(accept(chat)).rejects.toMatchObject({ code: 'invalid-grant' })
    await expect(signDecision(proposal, 'accept', leaf, { signedAt: now, delegation: legacy } as never))
      .rejects.toMatchObject({ code: 'legacy-delegation' })

    const theirs = await signDecision(proposal, 'accept', other, { signedAt: now })
    const agreement = await issueGrant(root, leaf.did, now, { use: 'agreement', act: ['accept'], exp: now + DAY })
    await expect(signDecision(proposal, 'accept', leaf, { signedAt: now, grant: agreement } as never)).rejects.toMatchObject({ code: 'missing-state' })
    await expect(signDecision(proposal, 'accept', leaf, { signedAt: now, grant: agreement, state: await issueState(other, [leaf.did], now) }))
      .rejects.toMatchObject({ code: 'invalid-state' })
    const mine = await accept(agreement)
    expect(mine).toMatchObject({ party: root.did, stateDigest: await stateDigest(state) })
    const states = [state]
    expect(await verifyAgreement(await createBundle(proposal, [theirs, mine], { states }), { now })).toMatchObject({ status: 'formed' })
    // The same decision signed over a chat grant or a legacy delegation instead.
    const { signature: _s, grant: _g, stateDigest: digest, ...base } = mine
    for (const extra of [{ grant: chat, stateDigest: digest }, { delegation: legacy }]) {
      const unsigned = { ...base, ...extra }
      const sig = await leaf.sign(utf8.encode(canonicalJson(unsigned)))
      const forged = { ...unsigned, signature: btoa(String.fromCharCode(...sig)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '') }
      const result = await verifyAgreement(await createBundle(proposal, [theirs, forged as never], { states }), { now })
      expect(result).toMatchObject({ status: 'pending', counts: { accepted: 1 } })
      expect(decisionId(forged as never)).not.toBe(decisionId(mine))
    }
  })
})

it('parses grants and state records strictly', async () => {
  const grant = await issueGrant(root, leaf.did, now)
  expect(parseGrant(JSON.stringify(grant))).toEqual(grant)
  for (const bad of ['{}', JSON.stringify(grant).replace('"v":1', '"v":1,"v":1')]) {
    expect(() => parseGrant(bad)).toThrow('invalid-grant')
  }
  const state = await issueState(root, [leaf.did], now, { next: await didHash(other.did) })
  expect(await parseState(JSON.stringify(state))).toEqual(state)
  await expect(parseState({ ...state, ts: now + 1 })).rejects.toThrow('invalid-state')
})
