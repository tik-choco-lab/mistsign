import { afterEach, expect, it, vi } from 'vitest'
import { canonicalJson } from '../json.js'
import { createTestSignerFromLabel } from '../testing/index.js'
import { agreementId, createBundle, createProposal, decisionId, mergeBundles, parseDecision, parseProposal,
  signDecision, verifyAgreement, verifyDecision } from './index.js'
import type { Proposal, ProposalFields, ProofAttachment } from './index.js'

const now = Date.UTC(2026, 11, 2)
const [alice, bob] = await Promise.all(['alice', 'bob'].map(k => createTestSignerFromLabel('mistsign-vector/' + k)))
const inputs: ProposalFields = {
  purpose: 'org.example:publish', createdAt: new Date(now).toISOString(), subjects: [],
  parties: [{ did: alice.did, role: 'constructor' }, { did: bob.did, role: 'constructor' }],
  terms: { mode: 'inline', mediaType: 'text/plain', text: 'Publish this revision.' },
  formation: { mode: 'roles', required: { constructor: 2 } }, timePolicy: 'self-declared-ok',
}
afterEach(() => vi.restoreAllMocks())

it('creates independent proposals, signs, transports and evaluates offline', async () => {
  const fetch = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'))
  const proposal = createProposal(inputs)
  expect(proposal.nonce).toMatch(/^[0-9a-f]{32}$/)
  expect(createProposal(inputs).nonce).not.toBe(proposal.nonce)
  const votes = await Promise.all([alice, bob].map(k => signDecision(proposal, 'accept', k, { signedAt: now })))
  const b = await createBundle(proposal, votes)
  const r = await verifyAgreement(new TextEncoder().encode(JSON.stringify(b)), { now, expectedAgreementId: agreementId(proposal) })
  expect(r).toMatchObject({ status: 'formed', counts: { accepted: 2 }, roleCounts: { constructor: { accepted: 2 } },
    missingRequirements: { constructor: 0 }, errors: [] })
  expect(await verifyDecision(proposal, canonicalJson(votes[0]), { now })).toMatchObject({ decisionId: decisionId(votes[0]), eligible: true })
  expect(fetch).not.toHaveBeenCalled()
})

it('takes ownership of signed fields before invoking an external signer', async () => {
  const p = createProposal(inputs)
  const original = canonicalJson(p)
  const ext = { 'org.example.snapshot': { v: 1, data: ['original'] } }
  const signer = { did: alice.did, async sign(payload: Uint8Array) {
    p.parties.reverse()
    ext['org.example.snapshot'].data[0] = 'changed'
    return alice.sign(payload)
  } }
  const d = await signDecision(p, 'accept', signer, { signedAt: now, extensions: ext })
  expect(d.extensions?.['org.example.snapshot'].data).toEqual(['original'])
  expect((await verifyDecision(original, d, { now })).eligible).toBe(true)
  await expect(verifyDecision(p, d, { now })).rejects.toMatchObject({ code: 'decision-agreement-mismatch' })
})

it('unions branches commutatively, associatively and idempotently, preserving withdrawals', async () => {
  const p = createProposal(inputs)
  const branches = await Promise.all(([['accept', alice], ['withdraw', alice], ['accept', bob]] as const)
    .map(async ([choice, k]) => createBundle(p, [await signDecision(p, choice, k, { signedAt: now })])))
  const [x, y, z] = branches
  const union = await mergeBundles(branches)
  expect(union.decisions).toHaveLength(3)
  for (const b of [await mergeBundles([z, x, y]), await mergeBundles([await mergeBundles([y, z]), x]),
    await mergeBundles([await mergeBundles([x, y]), z]), await mergeBundles([union, union])]) {
    expect(canonicalJson(b)).toEqual(canonicalJson(union))
    expect(await verifyAgreement(b, { now })).toEqual(await verifyAgreement(union, { now }))
  }
  expect(await verifyAgreement(union, { now })).toMatchObject({ status: 'rejected', counts: { negative: 1, accepted: 1 } })
})

it('rejects JS values which cannot be faithfully represented and never calls accessors', () => {
  const p = createProposal(inputs)
  const cyc: unknown[] = []
  cyc.push(cyc)
  const getter = vi.fn(() => true)
  const accessor = Object.defineProperty({}, 'field', { get: getter, enumerable: true })
  const hole = Array(1)
  const extra = Object.assign([], { key: 1 })
  for (const value of [-0, Infinity, NaN, undefined, 0n, '\udfff', new Date(), accessor, cyc, hole, extra,
    { [Symbol('hidden')]: true }, Object.defineProperty({}, 'hidden', { value: true })]) {
    expect(() => parseProposal({ ...p, extensions: { 'org.example.strict': { v: 1, data: value } } } as Proposal)).toThrow()
  }
  expect(getter).not.toHaveBeenCalled()
})

it('enforces exact document and container-depth limits, counting the enclosing bundle', async () => {
  const p = createProposal(inputs)
  function nested(n: number) {
    return canonicalJson({ ...p, extensions: { 'org.example.deep': { v: 1, data: null } } })
      .replace('"data":null', '"data":' + '['.repeat(n) + '0' + ']'.repeat(n))
  }
  expect(() => parseProposal(nested(125))).not.toThrow()
  expect(() => parseProposal(nested(126))).toThrow('resource-limit')
  await expect(createBundle(nested(125))).rejects.toMatchObject({ code: 'resource-limit' })
  const bytes = canonicalJson(p).padEnd(1 << 20)
  expect(parseProposal(bytes)).toEqual(p)
  expect(() => parseProposal(bytes + ' ')).toThrow('document-too-large')
  const d = await signDecision(p, 'accept', alice, { signedAt: now })
  const decision = canonicalJson(d).padEnd(64 << 10)
  expect(parseDecision(decision)).toEqual(d)
  expect(() => parseDecision(decision + ' ')).toThrow('document-too-large')
  expect(await verifyAgreement(new Uint8Array((16 << 20) + 1), { now })).toMatchObject({ status: 'error', errors: ['document-too-large'] })
})

it('rechecks union limits across individually valid bundles', async () => {
  const p = createProposal(inputs)
  const proof: ProofAttachment = { type: 'mistsign:proof', v: 1, target: { kind: 'proposal', id: agreementId(p) },
    mediaType: 'text/plain', sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', dataBase64: '' }
  const x = await createBundle(p, [], { proofs: Array.from({ length: 256 }, (_, i) => ({ ...proof, v: i + 1 })) })
  const y = await createBundle(p, [], { proofs: [{ ...proof, v: 257 }] })
  await expect(mergeBundles([x, y])).rejects.toMatchObject({ code: 'resource-limit' })
})

it('declines an expired proposal before calling the signer', async () => {
  const p = createProposal({ ...inputs, expiresAt: new Date(now + 1).toISOString() })
  const sign = vi.fn(alice.sign)
  await expect(signDecision(p, 'reject', { ...alice, sign }, { signedAt: now + 2 })).rejects.toMatchObject({ code: 'decision-after-deadline' })
  expect(sign).not.toHaveBeenCalled()
})

it('distinguishes local failures from untrusted evidence and a failed token from an unavailable verifier', async () => {
  const p = createProposal(inputs)
  const d = await signDecision(p, 'accept', alice, { signedAt: now })
  const b = await createBundle(p, [d], { timestamps: [{ decisionId: decisionId(d), tokenBase64: '' }] })
  expect(await verifyAgreement(b, { now: NaN })).toMatchObject({ status: 'error', errors: ['invalid-policy'] })
  expect(await verifyAgreement(b, { now, tsaRoots: ['root'], timestampVerifier: async () => { throw new Error() } }))
    .toMatchObject({ status: 'error', errors: ['crypto-error'] })
  const stream = new ReadableStream<Uint8Array>({ start(c) { c.error(new Error()) } })
  const withSubject = createProposal({ ...inputs, subjects: [{ id: 'x', size: 1, sha256: '0'.repeat(64), mediaType: 'text/plain' }] })
  expect(await verifyAgreement(await createBundle(withSubject), { now, contents: { x: stream } }))
    .toMatchObject({ status: 'error', errors: ['content-read-error'] })
})
