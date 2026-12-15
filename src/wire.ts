import { base64url, decodeEd25519Signature, utf8 } from './bytes.js'
import { ed25519PublicKeyFromDidKey } from './didKey.js'
import { MistsignError } from './errors.js'
import { canonicalJson } from './json.js'

/**
 * External Ed25519 signer supplied by the host. Structurally identical to
 * `DidSigner` in `@tik-choco/mistseed/identity/core`; mistsign defines it here so
 * it works without mistseed installed (src/mistseed-compat.test.ts keeps them in sync).
 */
export interface DidSigner {
  did: string
  /** Returns the raw 64-byte Ed25519 signature over `payload`. */
  sign(payload: Uint8Array): Promise<Uint8Array>
}

export function signingPayload(wire: object): Uint8Array {
  const { signature: _signature, ...unsigned } = wire as Record<string, unknown>
  return utf8.encode(canonicalJson(unsigned))
}

export async function verifyEd25519(did: string, payload: Uint8Array, signature: unknown): Promise<boolean> {
  const decoded = decodeEd25519Signature(signature)
  if (!decoded) return false
  try {
    const publicKey = await globalThis.crypto.subtle.importKey(
      'raw', new Uint8Array(ed25519PublicKeyFromDidKey(did)), 'Ed25519', false, ['verify'],
    )
    return await globalThis.crypto.subtle.verify('Ed25519', publicKey, new Uint8Array(decoded), new Uint8Array(payload))
  } catch { return false }
}

export async function verifyWire(wire: Record<string, unknown>): Promise<boolean> {
  if (typeof wire.fromId !== 'string') return false
  return verifyEd25519(wire.fromId, signingPayload(wire), wire.signature)
}

export async function signWire(wire: Record<string, unknown>, signer: DidSigner): Promise<string> {
  const payload = signingPayload(wire)
  // Check that an injected signer actually signs with the advertised DID;
  // unlike Go, we do not have access to its private key.
  const signature = await signer.sign(payload.slice())
  if (!(signature instanceof Uint8Array) || signature.length !== 64) throw new MistsignError('signature-mismatch')
  const encoded = base64url(signature)
  if (typeof wire.fromId !== 'string' || !await verifyEd25519(wire.fromId, payload, encoded)) {
    throw new MistsignError('signature-mismatch')
  }
  return encoded
}
