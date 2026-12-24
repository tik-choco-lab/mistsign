import { MistsignError } from './errors.js'

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const prefix = 'did:key:z'
const p = 2n ** 255n - 19n
// The y coordinates of the eight points whose order divides 8 (Ed25519 cofactor torsion).
const order8 = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n
const smallOrderY: readonly bigint[] = [0n, 1n, p - 1n, order8, p - order8]

/**
 * Whether one signature could hold for many messages (small-order point) or one
 * point could have several DIDs (non-canonical y). x = 0 with the sign bit set is
 * also non-canonical, but only occurs for y = 1 and y = -1, which are small-order.
 */
function isWeakPublicKey(publicKey: Uint8Array): boolean {
  let y = 0n
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? publicKey[i] & 0x7f : publicKey[i])
  return y >= p || smallOrderY.includes(y)
}

export function didKeyFromEd25519PublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new MistsignError('invalid-did')
  let n = 0xed01n
  for (const b of publicKey) n = (n << 8n) | BigInt(b)
  let encoded = ''
  while (n > 0n) {
    encoded = alphabet[Number(n % 58n)] + encoded
    n /= 58n
  }
  return prefix + encoded
}

/** Decode a canonical Ed25519 did:key, or throw invalid-did. Small-order and non-canonical keys are rejected. */
export function ed25519PublicKeyFromDidKey(did: string): Uint8Array {
  if (typeof did !== 'string' || did.length !== 56 || !did.startsWith(prefix)) {
    throw new MistsignError('invalid-did')
  }
  let n = 0n
  for (const c of did.slice(prefix.length)) {
    const digit = alphabet.indexOf(c)
    if (digit < 0) throw new MistsignError('invalid-did')
    n = n * 58n + BigInt(digit)
  }
  const publicKey = new Uint8Array(32)
  for (let i = 31; i >= 0; i--) {
    publicKey[i] = Number(n & 255n)
    n >>= 8n
  }
  if (n !== 0xed01n || didKeyFromEd25519PublicKey(publicKey) !== did ||
      isWeakPublicKey(publicKey)) throw new MistsignError('invalid-did')
  return publicKey
}

export function isEd25519DidKey(did: unknown): did is string {
  try {
    if (typeof did !== 'string') return false
    ed25519PublicKeyFromDidKey(did)
    return true
  } catch { return false }
}
