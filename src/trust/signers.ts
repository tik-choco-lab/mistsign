import { isEd25519DidKey } from '../didKey.js'
import { MistsignError } from '../errors.js'
import type { ErrorCode } from '../errors.js'
import { decodeText, MAX_SIGNATURE_SIZE } from '../json.js'
import type { JsonInput } from '../json.js'
import { nowInstant, parseTime } from '../time.js'
import type { Instant, TimeInput } from '../time.js'

export interface AllowedSigner {
  name: string
  did: string
  root: boolean
  validAfter?: string
  validBefore?: string
  types?: string[]
}
export type SignerMatchCode = Extract<ErrorCode,
  'signer-name-mismatch' | 'signer-root-required' | 'signer-type-mismatch' | 'signer-outside-period' | 'signer-unlisted'>
export interface SignerMatch {
  matched?: AllowedSigner
  periodChecked: boolean
  reasons: SignerMatchCode[]
}
export interface SignerMatchOptions {
  leaf: string
  /** Must be the root of a verified delegation, not a claimed root. */
  root?: string
  type?: string
  name?: string
  /** Date, milliseconds, or RFC3339 signedAt (including sub-ms precision). */
  at: TimeInput | string
}

// Go unicode.IsSpace / strings.TrimSpace (not JS's BOM-inclusive trim).
const SPACE = /[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/
const leftSpace = new RegExp('^' + SPACE.source + '+')
const rightSpace = new RegExp(SPACE.source + '+$')
const trim = (s: string) => s.replace(leftSpace, '').replace(rightSpace, '')
const invalid = (): never => { throw new MistsignError('invalid-signers') }

function cutName(line: string): [string, string] {
  if (!line.startsWith('"')) {
    const split = line.search(SPACE)
    const name = split < 0 ? line : line.slice(0, split)
    if (name.includes('"')) return invalid()
    return [name, split < 0 ? '' : line.slice(split).replace(leftSpace, '')]
  }
  let name = ''
  for (let i = 1; i < line.length; i++) {
    const c = line[i]
    if (c === '"') {
      const tail = line.slice(i + 1)
      if (tail && !SPACE.test(tail[0])) return invalid()
      return [name, tail.replace(leftSpace, '')]
    }
    if (c === '\\') {
      const next = line[++i]
      if (next !== '"' && next !== '\\') return invalid()
      name += next
    } else name += c
  }
  return invalid()
}

function cutValue(value: string): [string, string, boolean] {
  if (value.startsWith('"')) {
    const close = value.indexOf('"', 1)
    if (close < 0) return invalid()
    const tail = value.slice(close + 1)
    if (tail && !tail.startsWith(',')) return invalid()
    return [value.slice(1, close), tail, true]
  }
  const comma = value.indexOf(',')
  const token = comma < 0 ? value : value.slice(0, comma)
  if (token.includes('"') || SPACE.test(token)) return invalid()
  return [token, comma < 0 ? '' : value.slice(comma), false]
}

function signerTime(value: string): string {
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) value += 'T00:00:00Z'
  else if (!/^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value)) {
    return invalid()
  }
  value = value.toUpperCase()
  parseTime(value)
  return value
}

function parseEntry(line: string): AllowedSigner {
  const [name, rest] = cutName(line)
  if (!name || [...name].length > 200 || /\p{Cc}/u.test(name)) return invalid()
  let split = rest.length - 1
  while (split >= 0 && !SPACE.test(rest[split])) split--
  const did = trim(rest.slice(split + 1))
  if (!isEd25519DidKey(did)) return invalid()
  let options = trim(rest.slice(0, split + 1))
  const entry: AllowedSigner = { name, did, root: false }
  const seen = new Set<string>()
  while (options) {
    const split = options.search(/[=,]/)
    const key = split < 0 ? options : options.slice(0, split)
    let tail = split < 0 ? '' : options.slice(split)
    const hasValue = tail.startsWith('=')
    let value = '', quoted = false
    if (hasValue) [value, tail, quoted] = cutValue(tail.slice(1))
    if (seen.has(key)) return invalid()
    seen.add(key)
    switch (key) {
      case 'root':
        if (hasValue) return invalid()
        entry.root = true
        break
      case 'valid-after': entry.validAfter = signerTime(value); break
      case 'valid-before': entry.validBefore = signerTime(value); break
      case 'types':
        entry.types = value.split(',')
        if (!quoted || entry.types.includes('')) return invalid()
        break
      default: return invalid()
    }
    if (tail === ',') return invalid()
    options = tail.slice(1)
  }
  return entry
}

/** Parse an allowed signers list (1 MiB / 10,000 entries maximum). */
export function parseAllowedSigners(input: JsonInput): AllowedSigner[] {
  try {
    const entries: AllowedSigner[] = []
    for (const raw of decodeText(input, MAX_SIGNATURE_SIZE).split('\n')) {
      const line = trim(raw)
      if (!line || line.startsWith('#')) continue
      if (entries.length >= 10000) return invalid()
      entries.push(parseEntry(line))
    }
    return entries
  } catch (cause) {
    throw new MistsignError('invalid-signers', { cause })
  }
}

export function matchSignerAt(entries: readonly AllowedSigner[], leaf: string, root: string, kind: string, name: string, at: Instant): SignerMatch {
  const reasons = new Set<SignerMatchCode>()
  let periodChecked = false
  for (const entry of entries) {
    if (entry.did !== leaf && entry.did !== root) continue
    if (name && entry.name !== name) { reasons.add('signer-name-mismatch'); continue }
    if (entry.did !== leaf && !entry.root) { reasons.add('signer-root-required'); continue }
    if (!(entry.types ?? ['tc-sign:signature']).includes(kind)) { reasons.add('signer-type-mismatch'); continue }
    periodChecked ||= entry.validAfter !== undefined || entry.validBefore !== undefined
    if ((entry.validAfter !== undefined && at < parseTime(entry.validAfter)) ||
        (entry.validBefore !== undefined && at > parseTime(entry.validBefore))) {
      reasons.add('signer-outside-period')
      continue
    }
    return { matched: entry, periodChecked, reasons: [] }
  }
  if (!reasons.size) reasons.add('signer-unlisted')
  return { periodChecked, reasons: [...reasons] }
}

/** Match the first authorized signer, with inclusive date/time boundaries. */
export function matchAllowedSigner(entries: readonly AllowedSigner[], options: SignerMatchOptions): SignerMatch {
  const at = typeof options.at === 'string' ? parseTime(options.at) : nowInstant(options.at)
  return matchSignerAt(entries, options.leaf, options.root ?? '', options.type ?? 'tc-sign:signature', options.name ?? '', at)
}
