/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest'
import { canonicalJson, parseStrictJson, didKeyFromEd25519PublicKey, ed25519PublicKeyFromDidKey,
  signFile, signingPayload, timestampDigest, verify } from './index.js'
import type { ErrorCode, JsonInput, VerifyOptions, VerificationResult, VerificationStatus } from './index.js'
import { parseDelegation, verifyDelegation, verifyRevocation } from './trust/index.js'
import type { DelegationV1 } from './trust/index.js'
import { signRaw } from './grant.fixture.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { verifyTimestamp } from './timestamp/index.js'
import type { TimestampFailureCode } from './timestamp/index.js'
import { hex, sha256 } from './bytes.js'

interface Vector<I, E> { id: string; description: string; input: I; expected: E }
const bytes = (b64: string) => Uint8Array.from(atob(b64), c => c.charCodeAt(0))
// Inline the original bytes, not parsed JSON or UTF-8 text: SOURCE.json
// authenticates the exact vendored files (including whitespace and line endings).
const vectors = import.meta.glob<string>('../test/vectors/*.json', {
  eager: true, query: '?url&inline', import: 'default',
})
function readBytes(filename: string): Uint8Array {
  const url = vectors['../test/vectors/' + filename]
  if (!url?.startsWith('data:') || !url.includes(';base64,')) throw new Error('Invalid vector asset: ' + filename)
  return bytes(url.slice(url.indexOf(',') + 1))
}
function readJson<T>(filename: string): T {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readBytes(filename))) as T
}
function load<I, E>(category: string): Vector<I, E>[] {
  const data = readJson<{ version: number; category: string; cases: Vector<I, E>[] }>(category + '.json')
  if (data.version !== 1 || data.category !== category || new Set(data.cases.map(c => c.id)).size !== data.cases.length) {
    throw new Error('Invalid vector container: ' + category)
  }
  return data.cases
}
const raw = (text: string | undefined, b64: string | undefined): JsonInput =>
  text !== undefined ? text : bytes(b64!)
const utf8 = (value: string) => new TextEncoder().encode(value)
interface Valid { valid: boolean }

it('vendored vectors match SOURCE.json hashes', async () => {
  const manifest = readJson<{ commit: string; dirty: boolean; files: Record<string, string> }>('SOURCE.json')
  expect(manifest.commit).toMatch(/^[0-9a-f]{40,64}$/)
  expect(typeof manifest.dirty).toBe('boolean')
  expect(Object.keys(manifest.files).sort()).toEqual(Object.keys(vectors)
    .map(path => path.slice('../test/vectors/'.length)).filter(f => f !== 'SOURCE.json').sort())
  for (const [name, digest] of Object.entries(manifest.files)) {
    expect(hex(await sha256(readBytes(name))), name).toBe(digest)
  }
})

describe('stablejson', () => {
  for (const { id, input, expected } of load<
    { mode: 'canonical' | 'signature'; json?: string; jsonBase64?: string },
    Valid & { canonical?: string }
  >('stablejson')) {
    it(id, () => {
      const run = () => canonicalJson(parseStrictJson(raw(input.json, input.jsonBase64), input.mode))
      if (!expected.valid) expect(run).toThrow()
      else expect(run()).toBe(expected.canonical)
    })
  }
})

describe('didkey', () => {
  for (const { id, input, expected } of load<
    { seedLabel?: string; did?: string }, Valid & { did?: string; publicKeyHex?: string }
  >('didkey')) {
    it(id, async () => {
      const did = input.seedLabel ? (await createTestSignerFromLabel(input.seedLabel)).did : input.did!
      if (!expected.valid) expect(() => ed25519PublicKeyFromDidKey(did)).toThrow()
      else {
        const key = ed25519PublicKeyFromDidKey(did)
        expect(hex(key)).toBe(expected.publicKeyHex)
        expect(didKeyFromEd25519PublicKey(key)).toBe(expected.did)
        expect(did).toBe(expected.did)
      }
    })
  }
})

interface VectorFile { name: string; dataBase64: string }
describe('signature', () => {
  for (const { id, input, expected } of load<
    { seedLabel: string; file: VectorFile; signedAtMs: number; comment?: string; delegation?: DelegationV1; fromId?: string },
    Valid & { payload: string; signature: string; timestampDigestHex: string }
  >('signature')) {
    it(id, async () => {
      const signer = await createTestSignerFromLabel(input.seedLabel)
      const { name, dataBase64 } = input.file
      const options = { name, signedAt: input.signedAtMs, comment: input.comment }
      const claimed = { ...signer, did: input.fromId ?? signer.did }
      // Signatures from before grants stay reproducible, although signFile no longer issues them.
      const run = async () => {
        const { delegation } = input
        if (delegation === undefined) return signFile(bytes(dataBase64), claimed, options)
        await expect(signFile(bytes(dataBase64), claimed, { ...options, delegation } as never)).rejects.toThrow('legacy-delegation-not-allowed')
        if (!await verifyDelegation(delegation, { now: input.signedAtMs, leaf: claimed.did })) throw new Error('invalid delegation')
        return utf8(await signRaw(bytes(dataBase64), claimed, options, { delegation: parseDelegation(canonicalJson(delegation)) }))
      }
      if (!expected.valid) await expect(run()).rejects.toThrow()
      else {
        const signature = await run()
        expect(signature).toEqual(utf8(expected.signature))
        expect(signingPayload(JSON.parse(expected.signature))).toEqual(utf8(expected.payload))
        expect(hex(await timestampDigest(signature))).toBe(expected.timestampDigestHex)
      }
    })
  }
})

interface TimestampVector { tokenBase64: string; rootsBase64?: string[]; digestHex: string; nowMs: number }
interface ExpectedTimestamp extends Valid { genTime?: string; tsa?: string; accuracyNs?: number }
const fromHex = (s: string) => Uint8Array.from(s.match(/../g)!, byte => parseInt(byte, 16))
describe('timestamp', () => {
  const failures: Record<string, TimestampFailureCode> = {
    apple: 'timestamp-algorithm', 'imprint-mismatch': 'timestamp-imprint', 'wrong-root': 'timestamp-chain',
    truncated: 'timestamp-malformed', future: 'timestamp-future',
  }
  const cases = load<TimestampVector, ExpectedTimestamp>('timestamp')
  it('replays all 10 upstream timestamp cases', () => expect(cases).toHaveLength(10))
  for (const { id, input, expected } of cases) {
    it(id, async () => {
      const result = await verifyTimestamp(bytes(input.tokenBase64), {
        digest: fromHex(input.digestHex), roots: input.rootsBase64?.map(bytes), now: input.nowMs,
      })
      if (!expected.valid) expect(result).toEqual({ status: 'unverified', reason: failures[id] })
      else expect(result).toEqual({
        ...(input.rootsBase64 ? { status: 'verified' } : { status: 'unverified', reason: 'timestamp-no-roots' }),
        genTime: expected.genTime, tsa: expected.tsa,
        ...(expected.accuracyNs === undefined ? {} : { accuracyNs: BigInt(expected.accuracyNs) }),
      })
    })
  }

  it('reads DER, PEM text and multiple certificates per PEM bundle', async () => {
    const { input, expected } = cases.find(c => c.id === 'digicert')!
    const pem = new TextDecoder().decode(bytes(input.rootsBase64![0]))
    const der = bytes(pem.split('-----')[2].replace(/\s/g, ''))
    for (const root of [der, pem, pem.trimEnd() + '\n' + pem]) {
      expect(await verifyTimestamp(bytes(input.tokenBase64), {
        digest: fromHex(input.digestHex), now: input.nowMs, roots: [root],
      })).toMatchObject({ status: 'verified', genTime: expected.genTime })
    }
  })

  it('contains parser and crypto errors on seeded truncations and bit flips', async () => {
    const { input } = cases.find(c => c.id === 'digicert')!
    const token = bytes(input.tokenBase64)
    const options = { digest: fromHex(input.digestHex), now: input.nowMs, roots: input.rootsBase64!.map(bytes) }
    let state = 0x3161
    const next = () => (state = (Math.imul(state, 1664525) + 1013904223) >>> 0)
    for (let i = 0; i < 96; i++) {
      const cut = token.subarray(0, next() % token.length)
      expect((await verifyTimestamp(cut, options)).status).toBe('unverified')
      const mutated = token.slice()
      mutated[next() % mutated.length] ^= 1 << (next() % 8)
      // Some flips only affect an unused embedded certificate.
      expect(['unverified', 'verified']).toContain((await verifyTimestamp(mutated, options)).status)
    }
  })

  it('bounds DER length and depth and rejects indefinite or overflowing lengths', async () => {
    const options = { digest: new Uint8Array(32) }
    let deep = Uint8Array.of(5, 0)
    for (let i = 0; i < 40; i++) deep = Uint8Array.of(0x30, deep.length, ...deep)
    for (const token of [deep, Uint8Array.of(0x30, 0x80, 0, 0), Uint8Array.of(0x30, 0x84, 255, 255, 255, 255)]) {
      expect(await verifyTimestamp(token, options)).toEqual({ status: 'unverified', reason: 'timestamp-malformed' })
    }
    expect(await verifyTimestamp(new Uint8Array(65537), options)).toEqual({ status: 'unverified', reason: 'timestamp-too-large' })
    expect(await verify({ signature: '{}', options: { tsaRoots: ['invalid PEM'] } }))
      .toEqual({ status: 'error', exitCode: 1, diagnostic: 'timestamp-roots' })
  })
})

// Our codes are part of the API, independently of the upstream Japanese
// diagnostic strings. These case IDs fix the intended code semantics.
const EXPECTED_CODES: Record<string, ErrorCode> = {
  'expect-mismatch': 'expect-mismatch',
  'tampered-file': 'file-mismatch',
  'larger-file': 'file-mismatch',
  'smaller-file': 'file-mismatch',
  'tampered-signature': 'signature-mismatch',
  'malformed-signature': 'signature-mismatch',
  'padded-signature': 'signature-mismatch',
  'key-mismatch': 'signature-mismatch',
  'malformed-json': 'invalid-json',
  fraction: 'invalid-json',
  exponent: 'invalid-json',
  'unsafe-integer': 'invalid-json',
  'hidden-fraction': 'invalid-json',
  surrogate: 'invalid-json',
  'invalid-utf8': 'invalid-json',
  'unknown-field-tampered': 'signature-mismatch',
  'unknown-field-removed': 'signature-mismatch',
  'expired-root': 'expect-mismatch',
  'over-400-days': 'expect-mismatch',
  'leaf-mismatch': 'expect-mismatch',
  'root-equals-leaf': 'expect-mismatch',
  'iat-skew-outside': 'expect-mismatch',
  'delegation-removed': 'signature-mismatch',
  'future-outside': 'future-signed-at',
  'timestamp-required': 'timestamp-required',
  'timestamp-unverified-required': 'timestamp-required',
  'malformed-timestamp-with-roots': 'timestamp-malformed',
  'timestamp-wrong-root': 'timestamp-chain',
  'timestamp-wrong-imprint': 'timestamp-imprint',
  'timestamp-signed-at-outside': 'signed-at-after-timestamp',
  'timestamp-future-outside': 'timestamp-future',
  'timestamp-expired-delegation': 'expect-mismatch',
  'real-sha1': 'timestamp-algorithm',
  'revoked-equal': 'revoked-at-timestamp',
  'revoked-after': 'revoked-at-timestamp',
  'revocation-earliest': 'revoked-at-timestamp',
  'revoked-no-timestamp': 'revoked-without-timestamp',
  'revocation-invalid-delegation': 'revoked-without-timestamp',
  'revocation-input-error': 'invalid-revocation',
  'signers-expect-mismatch': 'expect-mismatch',
  'signers-no-root': 'signer-root-required',
  'signers-wrong-name': 'signer-name-mismatch',
  'signers-wrong-type': 'signer-type-mismatch',
  'signers-too-early': 'signer-outside-period',
  'signers-too-late': 'signer-outside-period',
  'signers-empty': 'signer-unlisted',
  'signers-unlisted': 'signer-unlisted',
  'signers-input-error': 'invalid-signers',
  'name-without-signers': 'signer-name-without-signers',
}

type ExpectedResult = Omit<VerificationResult, 'notices' | 'errors'> & { notices: string[]; errors: string[] }
interface VerifyVector {
  signature?: string
  signatureBase64?: string
  file: VectorFile
  nowMs: number
  expect?: string
  requireTimestamp?: boolean
  timestampBase64?: string
  rootsBase64?: string[]
  revocations?: string[]
  signers?: string
  signerName?: string
}
describe('verify', () => {
  const cases = load<VerifyVector, { status: VerificationStatus; exitCode: number; result?: ExpectedResult }>('verify')
  it('replays all 80 upstream verify cases (including the timestamp cases)', () => expect(cases).toHaveLength(80))
  for (const { id, input, expected } of cases) {
    it(id, async () => {
      const options: VerifyOptions = {
        // These vectors predate grants and fix how a legacy delegation is read on request.
        allowLegacyDelegation: true, now: input.nowMs, expect: input.expect, requireTimestamp: input.requireTimestamp,
        timestamp: input.timestampBase64 === undefined ? undefined : bytes(input.timestampBase64),
        tsaRoots: input.rootsBase64?.map(bytes), revocations: input.revocations,
        signers: input.signers, signerName: input.signerName,
      }
      const outcome = await verify({
        signature: raw(input.signature, input.signatureBase64),
        content: bytes(input.file.dataBase64), contentName: input.file.name, options,
      })
      expect(outcome.status).toBe(expected.status)
      expect(outcome.exitCode).toBe(expected.exitCode)
      if (outcome.status === 'error') {
        expect(expected.result).toBeUndefined()
        expect(outcome.diagnostic).toBe(EXPECTED_CODES[id])
        expect(outcome).not.toHaveProperty('result')
      } else {
        const { notices, errors, ...machine } = outcome.result
        const { notices: goNotices, errors: goErrors, ...goMachine } = expected.result!
        // The upstream copy predates the `legacy` mark.
        if (goMachine.delegation) goMachine.delegation = { ...goMachine.delegation, legacy: true }
        expect(machine).toStrictEqual(goMachine)
        const known = notices.filter(notice => notice !== 'legacy-delegation')
        expect(known).toHaveLength(goNotices.length)
        expect(errors).toHaveLength(goErrors.length)
        const late = ['timestamp-late', 'timestamp-future-boundary', 'timestamp-expired-delegation'].includes(id)
        expect(known).toEqual(goNotices.map(() => late ? 'timestamp-late' : 'signer-period-self-declared'))
        expect(errors).toEqual(EXPECTED_CODES[id] === undefined ? [] : [EXPECTED_CODES[id]])
      }
    })
  }
})

describe('delegation', () => {
  for (const { id, input, expected } of load<
    { delegation: unknown; nowMs: number; expectedLeaf: string }, Valid
  >('delegation')) {
    it(id, async () => {
      expect(await verifyDelegation(input.delegation, { now: input.nowMs, leaf: input.expectedLeaf })).toBe(expected.valid)
    })
  }
})

describe('revocation', () => {
  for (const { id, input, expected } of load<{ document: string }, Valid>('revocation')) {
    it(id, async () => {
      expect(await verifyRevocation(input.document)).toBe(expected.valid)
    })
  }
})
