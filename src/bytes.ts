export const utf8 = new TextEncoder()
export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

export function base64url(bytes: Uint8Array): string {
  return btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''))
    .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

/** Strict raw Base64URL, including canonical trailing bits, for Ed25519. */
export function decodeEd25519Signature(value: unknown): Uint8Array | undefined {
  if (typeof value !== 'string' || value.length !== 86 || !/^[A-Za-z0-9_-]+$/.test(value)) return
  const decoded = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/') + '=='), c => c.charCodeAt(0))
  if (decoded.length === 64 && base64url(decoded) === value) return decoded
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array(bytes)))
}
