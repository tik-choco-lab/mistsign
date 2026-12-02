import { utf8 } from '../bytes.js'
import { assertScalarString, decodeText } from '../json.js'
import type { JsonObject, JsonValue } from '../json.js'
import { MistsignError } from '../errors.js'
import { AgreementError, check } from './errors.js'

export const PROPOSAL_LIMIT = 1 << 20
export const DECISION_LIMIT = 64 << 10
export const BUNDLE_LIMIT = 16 << 20
const MAX_DEPTH = 128

/** Decode names before duplicate detection. Inspect number tokens before conversion to binary64. */
function parseRaw(source: string): JsonValue {
  let pos = 0
  const space = /[ \t\n\r]*/y
  const number = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y
  function whitespace() {
    space.lastIndex = pos
    space.exec(source)
    pos = space.lastIndex
  }
  function string(): string {
    check(source[pos] === '"', 'invalid-json')
    const start = pos++
    while (pos < source.length) {
      const c = source[pos++]
      if (c === '\\') pos++
      else if (c === '"') {
        let value: string
        try { value = JSON.parse(source.slice(start, pos)) } catch { throw new AgreementError('invalid-json') }
        assertScalarString(value)
        return value
      }
    }
    throw new AgreementError('invalid-json')
  }
  function value(depth: number): JsonValue {
    whitespace()
    const c = source[pos]
    if (c === '"') return string()
    if (c === '[' || c === '{') {
      check(depth <= MAX_DEPTH, 'resource-limit')
      pos++
      const array = c === '['
      const end = array ? ']' : '}'
      const list: JsonValue[] = []
      const obj: JsonObject = Object.create(null)
      whitespace()
      if (source[pos] !== end) {
        for (;;) {
          if (array) list.push(value(depth + 1))
          else {
            const key = string()
            check(!Object.hasOwn(obj, key), 'duplicate-key')
            whitespace()
            check(source[pos++] === ':', 'invalid-json')
            obj[key] = value(depth + 1)
          }
          whitespace()
          if (source[pos] !== ',') break
          pos++
          whitespace()
        }
      }
      check(source[pos++] === end, 'invalid-json')
      return array ? list : obj
    }
    for (const literal of ['true', 'false', 'null']) {
      if (source.startsWith(literal, pos)) {
        pos += literal.length
        return literal === 'null' ? null : literal === 'true'
      }
    }
    number.lastIndex = pos
    const token = number.exec(source)?.[0]
    check(token, 'invalid-json')
    pos += token.length
    const n = Number(token)
    check(Number.isSafeInteger(n) && String(n) === token, 'invalid-number')
    return n
  }
  const result = value(1)
  whitespace()
  check(pos === source.length, 'invalid-json')
  return result
}

/** Snapshot without invoking toJSON/getters or allowing a DAG to expand past the byte budget. */
function snapshot(input: unknown, limit: number): JsonValue {
  let remaining = limit
  function charge(bytes: number) {
    remaining -= bytes
    check(remaining >= 0, 'document-too-large')
  }
  function string(s: string) {
    check(s.length <= remaining, 'document-too-large')
    assertScalarString(s)
    charge(utf8.encode(JSON.stringify(s)).length)
  }
  const ancestors = new Set<object>()
  function copy(v: unknown, depth: number): JsonValue {
    if (typeof v === 'string') { string(v); return v }
    if (typeof v === 'number') {
      check(Number.isSafeInteger(v) && !Object.is(v, -0), 'invalid-number')
      charge(String(v).length)
      return v
    }
    if (v === null || typeof v === 'boolean') { charge(String(v).length); return v }
    check(typeof v === 'object' && !ancestors.has(v), 'invalid-json')
    check(depth <= MAX_DEPTH, 'resource-limit')
    ancestors.add(v)
    charge(2)
    const list = Array.isArray(v)
    const proto = Object.getPrototypeOf(v)
    check(list ? proto === Array.prototype : proto === null || proto === Object.prototype, 'invalid-json')
    const result: JsonValue[] | JsonObject = list ? [] : Object.create(null)
    const keys = Reflect.ownKeys(v)
    if (list) check(keys.length === v.length + 1, 'invalid-json')
    let count = 0
    for (const key of keys) {
      if (list && key === 'length') continue
      const prop = Object.getOwnPropertyDescriptor(v, key)!
      check(typeof key === 'string' && prop.enumerable && 'value' in prop, 'invalid-json')
      if (count++) charge(1)
      if (Array.isArray(result)) {
        check(key === String(result.length), 'invalid-json')
        result.push(copy(prop.value, depth + 1))
      } else {
        string(key)
        charge(1)
        result[key] = copy(prop.value, depth + 1)
      }
    }
    ancestors.delete(v)
    return result
  }
  return copy(input, 1)
}

export function readDocument(input: unknown, limit: number): JsonObject {
  try {
    const v = typeof input === 'string' || input instanceof Uint8Array
      ? parseRaw(decodeText(input, limit)) : snapshot(input, limit)
    check(v !== null && typeof v === 'object' && !Array.isArray(v))
    return v
  } catch (err) {
    if (err instanceof MistsignError && (err.code === 'invalid-utf8' || err.code === 'invalid-surrogate' ||
        err.code === 'document-too-large')) throw new AgreementError(err.code)
    throw err
  }
}
