import { MistsignError } from './errors.js'

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const prefix = 'did:key:z'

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

/** Decode a canonical Ed25519 did:key, or throw invalid-did. */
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
  if (n !== 0xed01n || didKeyFromEd25519PublicKey(publicKey) !== did) throw new MistsignError('invalid-did')
  return publicKey
}

export function isEd25519DidKey(did: unknown): did is string {
  try {
    if (typeof did !== 'string') return false
    ed25519PublicKeyFromDidKey(did)
    return true
  } catch { return false }
}
