// DER values retain their original TLV for CMS signatures, issuer names and TBS.
export interface Der {
  tag: number
  raw: Uint8Array<ArrayBuffer>
  body: Uint8Array<ArrayBuffer>
  children: Der[]
}

export function check(ok: unknown): asserts ok {
  if (!ok) throw new Error('Invalid DER')
}

export function decode(bytes: Uint8Array<ArrayBuffer>): Der {
  let offset = 0
  let nodes = 0
  function read(end: number, depth: number): Der {
    check(depth <= 32 && ++nodes <= 16384 && end - offset >= 2)
    const start = offset
    const tag = bytes[offset++]
    check(tag !== 0 && (tag & 31) !== 31)
    let length = bytes[offset++]
    if (length >= 128) {
      const count = length - 128
      check(count > 0 && count <= 4 && count <= end - offset && bytes[offset] !== 0)
      length = 0
      for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++]
      check(length >= 128)
    }
    check(length <= end - offset)
    const limit = offset + length
    const body = bytes.subarray(offset, limit)
    const children: Der[] = []
    if (tag & 32) {
      while (offset < limit) children.push(read(limit, depth + 1))
    } else {
      offset = limit
    }
    return { tag, body, raw: bytes.subarray(start, limit), children }
  }
  const value = read(bytes.length, 0)
  check(offset === bytes.length)
  return value
}

export function tagged(value: Der | undefined, tag: number): Der {
  check(value?.tag === tag)
  return value
}

export function fields(value: Der | undefined, tag = 0x30, min = 0, max = Infinity): Der[] {
  const children = tagged(value, tag).children
  check(children.length >= min && children.length <= max)
  return children
}

export function only(value: Der | undefined, tag: number): Der {
  return fields(value, tag, 1, 1)[0]
}

export function oid(value: Der): string {
  const bytes = tagged(value, 6).body
  check(bytes.length > 0)
  const arcs: number[] = []
  let arc = 0
  for (const b of bytes) {
    check(!(arc === 0 && b === 128))
    arc = arc * 128 + (b & 127)
    check(arc <= 0x7fffffff)
    if (b < 128) {
      if (!arcs.length) {
        const first = Math.min(2, Math.floor(arc / 40))
        arcs.push(first)
        arc -= first * 40
      }
      arcs.push(arc)
      arc = 0
    }
  }
  check(bytes[bytes.length - 1] < 128)
  return arcs.join('.')
}

export function intBytes(value: Der, tag = 2): Uint8Array<ArrayBuffer> {
  const bytes = tagged(value, tag).body
  check(bytes.length && !(bytes.length > 1 &&
    ((bytes[0] === 0 && bytes[1] < 128) || (bytes[0] === 255 && bytes[1] >= 128))))
  return bytes
}

export function positive(value: Der, tag = 2): Uint8Array<ArrayBuffer> {
  const bytes = intBytes(value, tag)
  check(bytes[0] < 128)
  return bytes[0] === 0 ? bytes.subarray(1) : bytes
}

export function uint(value: Der, tag = 2): number {
  const bytes = positive(value, tag)
  check(bytes.length <= 7)
  let n = 0
  for (const b of bytes) n = n * 256 + b
  check(Number.isSafeInteger(n))
  return n
}

export function bool(value: Der): boolean {
  const b = tagged(value, 1).body
  check(b.length === 1 && (b[0] === 0 || b[0] === 255))
  return b[0] !== 0
}

export function bitString(value: Der, aligned = true): Uint8Array<ArrayBuffer> {
  const b = tagged(value, 3).body
  check(b.length > 0 && b[0] < 8)
  if (aligned || b.length === 1) check(b[0] === 0)
  check((b[b.length - 1] & ((1 << b[0]) - 1)) === 0)
  return b.subarray(1)
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

export interface Algorithm { id: string; params?: Der }
export function algorithm(value: Der): Algorithm {
  const [id, params] = fields(value, 0x30, 1, 2)
  return { id: oid(id), params }
}
export const nullOrAbsent = (p?: Der) => !p || (p.tag === 5 && p.body.length === 0)
