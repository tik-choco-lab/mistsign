import { describe, expect, it } from 'vitest'
import { Sha256 } from './sha256.js'
import { hex, utf8 } from './bytes.js'

// Fixed seed: any failing length, payload and partition are reproducible.
function prng(seed: number) {
  return () => {
    seed ^= seed << 13
    seed ^= seed >>> 17
    seed ^= seed << 5
    return seed >>> 0
  }
}

describe('incremental SHA-256 additional coverage', () => {
  // The other NIST known-answer examples (empty, abc, 448 bits, million a)
  // and fixed chunk sizes are exercised by phase1.test.ts.
  it('matches the known 896-bit multi-block digest', () => {
    const bytes = utf8.encode('abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn' +
      'hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu')
    expect(hex(new Sha256().update(bytes).digest()))
      .toBe('cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1')
  })

  it('matches Web Crypto for seeded random payloads and partitions', async () => {
    const next = prng(0x53484132)
    const boundaries = [0, 1, 2, 54, 55, 56, 57, 62, 63, 64, 65, 66,
      118, 119, 120, 121, 126, 127, 128, 129, 130, 255, 256, 257, 65535, 65536, 65537]
    const lengths = [...boundaries, ...Array.from({ length: 96 }, () => next() % 8193)]
    for (const length of lengths) {
      // Non-zero byteOffset also checks correct handling of typed-array views.
      const input = Uint8Array.from({ length: length + 7 }, () => next() & 255).subarray(3, length + 3)
      const reference = new Uint8Array(await crypto.subtle.digest('SHA-256', input))
      expect(new Sha256().update(input).digest(), `single update, length=${length}`).toEqual(reference)
      for (let partition = 0; partition < 4; partition++) {
        const hash = new Sha256().update(new Uint8Array())
        for (let offset = 0; offset < length;) {
          const end = Math.min(length, offset + 1 + next() % (partition % 2 ? 4096 : 129))
          hash.update(input.subarray(offset, end)).update(new Uint8Array())
          offset = end
        }
        expect(hash.digest(), `length=${length}, partition=${partition}`).toEqual(reference)
      }
    }
  })

  it('rejects updates and a second digest after finalization', () => {
    const hash = new Sha256().update(utf8.encode('abc'))
    hash.digest()
    expect(() => hash.update(new Uint8Array())).toThrow('SHA-256 already finalized')
    expect(() => hash.digest()).toThrow('SHA-256 already finalized')
  })
})
