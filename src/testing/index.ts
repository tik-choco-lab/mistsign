import { didKeyFromEd25519PublicKey } from '../didKey.js'
import { sha256, utf8 } from '../bytes.js'
import type { DidSigner } from '../wire.js'

/** Test-only deterministic in-memory signer. Never use public fixture seeds in production. */
export async function createTestSigner(seed: Uint8Array): Promise<DidSigner> {
  if (seed.length !== 32) throw new RangeError('Expected 32-byte Ed25519 seed')
  // RFC 8410 PKCS#8 encoding of an Ed25519 seed only.
  const pkcs8 = new Uint8Array(48)
  pkcs8.set([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20])
  pkcs8.set(seed, 16)
  const subtle = globalThis.crypto.subtle
  const key = await subtle.importKey('pkcs8', pkcs8, 'Ed25519', true, ['sign'])
  const jwk = await subtle.exportKey('jwk', key)
  if (!jwk.x) throw new Error('Ed25519 public key not available')
  const publicKey = Uint8Array.from(atob(jwk.x.replaceAll('-', '+').replaceAll('_', '/') + '='), c => c.charCodeAt(0))
  return {
    did: didKeyFromEd25519PublicKey(publicKey),
    async sign(bytes) {
      return new Uint8Array(await subtle.sign('Ed25519', key, new Uint8Array(bytes)))
    },
  }
}

/** Derive a 32-byte test seed from SHA-256(UTF-8(label)), as in tc-sign vectors. */
export async function createTestSignerFromLabel(label: string): Promise<DidSigner> {
  return createTestSigner(await sha256(utf8.encode(label)))
}
