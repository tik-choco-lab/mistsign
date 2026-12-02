import { describe, expect, it } from 'vitest'
import { Sha256 } from './sha256.js'
import { hex, sha256, utf8 } from './bytes.js'
import { canonicalJson, parseStrictJson, signFile, verify, MAX_SIGNATURE_SIZE } from './index.js'
import { parseAllowedSigners, matchAllowedSigner } from './trust/index.js'
import { createTestSignerFromLabel } from './testing/index.js'

describe('incremental SHA-256', () => {
  it.each([
    ['', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
    ['abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
    ['abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'],
    ['a'.repeat(1000000), 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0'],
  ])('known digest (%#)', (message, expected) => {
    const hash = new Sha256(), bytes = utf8.encode(message)
    for (let i = 0; i < bytes.length; i += 37) hash.update(bytes.subarray(i, i + 37))
    expect(hex(hash.digest())).toBe(expected)
  })

  it('matches Web Crypto at padding/block/chunk boundaries', async () => {
    for (const length of [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1048581]) {
      const bytes = Uint8Array.from({ length }, (_, i) => (i * 239 + 13) & 255)
      const expected = await sha256(bytes)
      for (const chunk of [1, 17, 64, 1023, 65536]) {
        const hash = new Sha256()
        for (let i = 0; i < bytes.length; i += chunk) hash.update(bytes.subarray(i, i + chunk))
        expect(hash.digest()).toEqual(expected)
      }
    }
  })
})

const now = Date.UTC(2026, 11, 1)
function stream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  let i = 0
  return new ReadableStream({
    pull(controller) {
      if (i >= bytes.length) controller.close()
      else {
        controller.enqueue(bytes.subarray(i, i + 7141))
        i += 7141
      }
    },
  })
}

it('File, Blob, Uint8Array and stream sign identically; TS verification round trip', async () => {
  const signer = await createTestSignerFromLabel('round-trip')
  const bytes = Uint8Array.from({ length: 200003 }, (_, i) => i & 255)
  const opts = { name: 'example.bin', signedAt: now, comment: '' }
  const file = new File([bytes], opts.name)
  const blob = new Blob([bytes])
  const progress: number[] = []
  const signature = await signFile(bytes, signer, opts)
  expect(await signFile(file, signer, { signedAt: now, comment: '' })).toEqual(signature)
  expect(await signFile(blob, signer, opts)).toEqual(signature)
  expect(await signFile(stream(bytes), signer, { ...opts, progress: n => progress.push(n) })).toEqual(signature)
  expect(progress.at(-1)).toBe(bytes.length)
  expect(progress.length).toBeGreaterThan(1)
  const verified = await verify({ signature, content: stream(bytes), contentName: opts.name, options: { now, expect: signer.did } })
  expect(verified).toMatchObject({ status: 'verified', exitCode: 0, result: {
    valid: true, identity: { checked: true, by: ['expect'] }, file: { nameMatches: true }, comment: '',
  } })
  expect(await verify({ signature, content: file, options: { now } })).toMatchObject({ status: 'signer-unconfirmed' })
  expect(await verify({ signature, content: file, options: { now, requireTimestamp: true } }))
    .toMatchObject({ status: 'invalid', result: { errors: ['timestamp-required'] } })
  expect(await verify({ signature, content: file, options: { now, timestamp: new Uint8Array(), tsaRoots: [] } }))
    .toMatchObject({ status: 'invalid', result: { errors: ['timestamp-unsupported'] } })
  expect(await verify({ signature, content: new Uint8Array(), contentName: opts.name, options: { now } }))
    .toMatchObject({ status: 'invalid', result: { errors: ['file-mismatch'] } })
})

it('does not consume content for invalid signatures and cancels oversized streams', async () => {
  let canceled = false
  const content = new ReadableStream<Uint8Array>({
    pull(controller) { controller.enqueue(new Uint8Array(5)) },
    cancel() { canceled = true },
  }, { highWaterMark: 0 })
  const signer = await createTestSignerFromLabel('early-return')
  expect(await verify({ signature: '{}', content, options: { now } })).toMatchObject({ status: 'invalid' })
  expect(content.locked).toBe(false)
  expect(canceled).toBe(false)
  const signature = await signFile(new Uint8Array(4), signer, { name: 'test', signedAt: now })
  expect(await verify({ signature, content, options: { now } })).toMatchObject({ status: 'invalid' })
  expect(content.locked).toBe(false)
  expect(canceled).toBe(true)
})

it('limits JSON and verifies all original tokens before parsing', async () => {
  expect(() => parseStrictJson(' '.repeat(MAX_SIGNATURE_SIZE - 2) + '{}', 'signature')).not.toThrow()
  expect(() => parseStrictJson(' '.repeat(MAX_SIGNATURE_SIZE) + '{}', 'signature')).toThrow('document-too-large')
  expect(await verify({ signature: new Uint8Array(MAX_SIGNATURE_SIZE + 1) }))
    .toEqual({ status: 'error', exitCode: 1, diagnostic: 'document-too-large' })
  expect(() => parseStrictJson('{"x":"\\ud800","x":2}', 'signature')).toThrow()
  expect(() => parseStrictJson('{"x":1e999,"x":2}')).toThrow()
  expect(() => parseStrictJson(new Uint8Array([0xef, 0xbb, 0xbf, 0x31]))).toThrow()
  expect(() => parseStrictJson('"' + String.fromCharCode(0xd800) + '"')).toThrow()
  expect(canonicalJson(parseStrictJson('{"__proto__":{"a":1},"a":-0,"10":1,"2":2}')))
    .toBe('{"10":1,"2":2,"__proto__":{"a":1},"a":0}')
  const deep = '['.repeat(9000) + '0' + ']'.repeat(9000)
  expect(canonicalJson(parseStrictJson(deep))).toBe(deep)
})

it('allowed signers parse Go whitespace/quoting rules and compare exact instants', async () => {
  const { did } = await createTestSignerFromLabel('allowed-signers')
  const lines = ' \t# comment\r\n"Team \\"one\\" \\\\ two" root,valid-after="2026-12-01",valid-before=2026-12-01T09:00:00.000000001+09:00,types="tc-sign:signature,other kind"\u3000' + did
  const entries = parseAllowedSigners(lines)
  expect(entries[0]).toMatchObject({ name: 'Team "one" \\ two', root: true, did })
  expect(matchAllowedSigner(entries, { leaf: did, at: now }).matched).toBe(entries[0])
  expect(matchAllowedSigner(entries, { leaf: did, at: '2026-12-01T00:00:00.000000002Z' }).reasons)
    .toEqual(['signer-outside-period'])
  for (const options of ['root,root', 'root=false', 'types=tc-sign:signature', 'types="a,"', 'unknown', 'root,',
    'valid-before=2026-02-30', 'valid-before=2026-02-01T01:24:00+09:60']) {
    expect(() => parseAllowedSigners('name ' + options + ' ' + did), options).toThrow('invalid-signers')
  }
  expect(() => parseAllowedSigners('#' + 'x'.repeat(MAX_SIGNATURE_SIZE))).toThrow('invalid-signers')
  expect(() => parseAllowedSigners(('name ' + did + '\n').repeat(10001))).toThrow('invalid-signers')
})
