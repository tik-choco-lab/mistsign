import { MistsignError } from './errors.js'

export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject
export type JsonObject = { [key: string]: JsonValue }
export type JsonInput = string | Uint8Array
export type JsonMode = 'canonical' | 'signature'
export const MAX_SIGNATURE_SIZE = 1 << 20
const encoder = new TextEncoder()

export function assertScalarString(value: string): void {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i)
    if (c >= 0xd800 && c <= 0xdbff) {
      const low = value.charCodeAt(++i)
      if (!(low >= 0xdc00 && low <= 0xdfff)) throw new MistsignError('invalid-surrogate')
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new MistsignError('invalid-surrogate')
    }
  }
}

/** Decode without replacing invalid UTF-8 or silently stripping a BOM. */
export function decodeText(input: JsonInput, limit?: number): string {
  if (typeof input === 'string') {
    if (limit !== undefined && (input.length > limit || encoder.encode(input).length > limit)) {
      throw new MistsignError('document-too-large')
    }
    assertScalarString(input)
    return input
  }
  if (limit !== undefined && input.byteLength > limit) throw new MistsignError('document-too-large')
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input)
  } catch (cause) {
    throw new MistsignError('invalid-utf8', { cause })
  }
}

/**
 * tc-sign JSON input rules, before JSON.parse can lose duplicate tokens or
 * normalize number spellings. Duplicate keys are intentionally last-wins.
 */
export function parseStrictJson(input: JsonInput, mode: JsonMode = 'canonical'): JsonValue {
  const source = decodeText(input, mode === 'signature' ? MAX_SIGNATURE_SIZE : undefined)
  const numberToken = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y
  let inString = false
  let depth = 0
  const unicodeEscape = (position: number): number => {
    const hex = source.slice(position, position + 4)
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new MistsignError('invalid-surrogate')
    return Number.parseInt(hex, 16)
  }
  for (let i = 0; i < source.length; i++) {
    const c = source[i]
    if (c === '"') { inString = !inString; continue }
    if (inString) {
      if (c !== '\\') continue
      if (source[++i] !== 'u') continue
      const high = unicodeEscape(i + 1)
      i += 4
      if (high >= 0xdc00 && high <= 0xdfff) throw new MistsignError('invalid-surrogate')
      if (high >= 0xd800 && high <= 0xdbff) {
        if (source.slice(i + 1, i + 3) !== '\\u') throw new MistsignError('invalid-surrogate')
        const low = unicodeEscape(i + 3)
        if (low < 0xdc00 || low > 0xdfff) throw new MistsignError('invalid-surrogate')
        i += 6
      }
      continue
    }
    if (c === '{' || c === '[') {
      if (++depth > 10000) throw new MistsignError('invalid-json')
    } else if (c === '}' || c === ']') depth--
    if (c === '-' || (c >= '0' && c <= '9')) {
      numberToken.lastIndex = i
      const token = numberToken.exec(source)?.[0]
      if (!token) throw new MistsignError('invalid-json')
      const n = Number(token)
      if (!Number.isFinite(n) || (mode === 'signature' && (/[.eE]/.test(token) || !Number.isSafeInteger(n)))) {
        throw new MistsignError('invalid-number')
      }
      i += token.length - 1
    }
  }
  try {
    return JSON.parse(source) as JsonValue
  } catch (cause) {
    throw new MistsignError('invalid-json', { cause })
  }
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return a.length - b.length
}

/** Emit JSON directly: object enumeration would reorder integer-like keys. */
function stringify(value: unknown, pretty: boolean): string {
  const chunks: string[] = []
  const ancestors = new Set<object>()
  type Task = { value: unknown; depth: number } | { text: string } | { end: object }
  const stack: Task[] = [{ value, depth: 0 }]
  const whitespace = (depth: number) => pretty ? '\n' + '  '.repeat(depth) : ''
  while (stack.length) {
    const task = stack.pop()!
    if ('text' in task) { chunks.push(task.text); continue }
    if ('end' in task) { ancestors.delete(task.end); continue }
    const { value: v, depth } = task
    if (typeof v === 'string') {
      assertScalarString(v)
      chunks.push(JSON.stringify(v))
    } else if (v === null || typeof v === 'boolean') {
      chunks.push(String(v))
    } else if (typeof v === 'number') {
      if (!Number.isFinite(v)) throw new MistsignError('invalid-number')
      chunks.push(JSON.stringify(v))
    } else if (typeof v === 'object') {
      if (ancestors.has(v)) throw new MistsignError('invalid-json')
      ancestors.add(v)
      const array = Array.isArray(v)
      if (!array && Object.getPrototypeOf(v) !== null && Object.getPrototypeOf(v) !== Object.prototype) {
        throw new MistsignError('invalid-json')
      }
      const keys = array ? Array.from({ length: v.length }, (_, i) => String(i)) :
        Object.keys(v).map(key => {
          assertScalarString(key)
          return { key, bytes: encoder.encode(key) }
        }).sort((a, b) => compareBytes(a.bytes, b.bytes)).map(({ key }) => key)
      chunks.push(array ? '[' : '{')
      stack.push({ end: v }, { text: (keys.length ? whitespace(depth) : '') + (array ? ']' : '}') })
      for (let i = keys.length - 1; i >= 0; i--) {
        const key = keys[i]
        stack.push({ value: (v as Record<string, unknown>)[key], depth: depth + 1 })
        stack.push({ text: (i ? ',' : '') + whitespace(depth + 1) +
          (array ? '' : JSON.stringify(key) + (pretty ? ': ' : ':')) })
      }
    } else {
      throw new MistsignError('invalid-json')
    }
  }
  return chunks.join('')
}

/** Go stablejson-compatible canonical JSON (UTF-8 key order, finite binary64). */
export function canonicalJson(value: unknown): string { return stringify(value, false) }

/** Sorted JSON with two-space indentation and a final LF, as in Go PrettySignature. */
export function prettyJson(value: unknown): string { return stringify(value, true) + '\n' }
