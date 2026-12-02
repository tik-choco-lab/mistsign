/// <reference types="node" />
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { canonicalJson, parseStrictJson, didKeyFromEd25519PublicKey, ed25519PublicKeyFromDidKey,
  signFile, signingPayload, timestampDigest, verify } from './index.js'
import type { ErrorCode, JsonInput, VerifyOptions, VerificationResult, VerificationStatus } from './index.js'
import { verifyDelegation, verifyRevocation } from './trust/index.js'
import type { DelegationV1 } from './trust/index.js'
import { createTestSignerFromLabel } from './testing/index.js'

interface Vector<I, E> { id: string; description: string; input: I; expected: E }
const directory = new URL('../test/vectors/', import.meta.url)
function readJson<T>(filename: string): T {
  return JSON.parse(readFileSync(new URL(filename, directory), 'utf8')) as T
}
function load<I, E>(category: string): Vector<I, E>[] {
  const data = readJson<{ version: number; category: string; cases: Vector<I, E>[] }>(category + '.json')
  if (data.version !== 1 || data.category !== category || new Set(data.cases.map(c => c.id)).size !== data.cases.length) {
    throw new Error('Invalid vector container: ' + category)
  }
  return data.cases
}
const bytes = (b64: string) => Uint8Array.from(Buffer.from(b64, 'base64'))
const raw = (text: string | undefined, b64: string | undefined): JsonInput =>
  text !== undefined ? text : bytes(b64!)
const hex = (value: Uint8Array) => Buffer.from(value).toString('hex')
const utf8 = (value: string) => new TextEncoder().encode(value)
interface Valid { valid: boolean }

it('vendored vectors match SOURCE.json hashes', () => {
  const manifest = readJson<{ commit: string; dirty: boolean; files: Record<string, string> }>('SOURCE.json')
  expect(manifest.commit).toMatch(/^[0-9a-f]{40,64}$/)
  expect(typeof manifest.dirty).toBe('boolean')
  expect(Object.keys(manifest.files).sort()).toEqual(readdirSync(directory).filter(f => f.endsWith('.json') && f !== 'SOURCE.json').sort())
  for (const [name, digest] of Object.entries(manifest.files)) {
    expect(createHash('sha256').update(readFileSync(new URL(name, directory))).digest('hex'), name).toBe(digest)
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
      const run = () => signFile(bytes(input.file.dataBase64), { ...signer, did: input.fromId ?? signer.did }, {
        name: input.file.name, signedAt: input.signedAtMs, comment: input.comment, delegation: input.delegation,
      })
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

// Only these cases require RFC 3161 validation with trust roots.
// Token absence / unverified tokens / requireTimestamp are still tested.
const RFC3161_SKIPS = [
  'timestamp-verified',
  'malformed-timestamp-with-roots',
  'timestamp-wrong-root',
  'timestamp-wrong-imprint',
  'timestamp-signed-at-boundary',
  'timestamp-signed-at-outside',
  'timestamp-late',
  'timestamp-future-boundary',
  'timestamp-future-outside',
  'timestamp-expired-delegation',
  'real-timestamp',
  'real-sha1',
  'revoked-before',
  'revoked-equal',
  'revoked-after',
  'revocation-earliest',
  'signers-timestamp',
] as const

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
  it('RFC 3161-only skip list matches fixture requirements exactly', () => {
    expect(cases.filter(c => c.input.timestampBase64 !== undefined && c.input.rootsBase64 !== undefined)
      .map(c => c.id).sort()).toEqual([...RFC3161_SKIPS].sort())
  })
  for (const { id, input, expected } of cases) {
    const skip = (RFC3161_SKIPS as readonly string[]).includes(id)
    it.skipIf(skip)(id, async () => {
      const options: VerifyOptions = {
        now: input.nowMs, expect: input.expect, requireTimestamp: input.requireTimestamp,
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
        expect(machine).toStrictEqual(goMachine)
        expect(notices).toHaveLength(goNotices.length)
        expect(errors).toHaveLength(goErrors.length)
        expect(notices).toEqual(goNotices.map(() => 'signer-period-self-declared'))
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
