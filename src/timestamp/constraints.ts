import { check, fields } from './der.js'
import type { Der } from './der.js'

type Name = { tag: number; text: string; ip: Uint8Array }
export interface NameConstraints { permitted: Name[]; excluded: Name[]; unhandled: boolean }

function domain(s: string, subtree = false): string {
  const labels = subtree && s.startsWith('.') ? s.slice(1) : s
  check(s === '' || (labels.length > 0 && !/[^!-~]|^\.|\.$|\.\./.test(labels)))
  return s.toLowerCase()
}

// Normalize the local part's quoting, but preserve its case.
function mailbox(s: string): [string, string] {
  const quoted = s.startsWith('"')
  let i = quoted ? 1 : 0
  let local = ''
  while (i < s.length) {
    const c = s[i++]
    if (quoted && c === '"') break
    if (!quoted && c === '@') { i--; break }
    if (c === '\\') {
      check(i < s.length)
      const escaped = s[i++]
      if (quoted) check(!/[\x00\n\r]/.test(escaped))
      local += escaped
    } else {
      if (quoted) check(!/[\x00\t\n\r]/.test(c))
      else check(/^[a-zA-Z0-9!#$%&'*+/=?^_\x60{|}~.-]$/.test(c))
      local += c
    }
  }
  check(s[i] === '@' && (quoted || (local.length > 0 && !/^\.|\.$|\.\./.test(local))))
  return [local, domain(s.slice(i + 1))]
}

function uriHost(uri: string): string {
  check(!/[\x00-\x20\x7f\\]|%(?![0-9a-f]{2})/i.test(uri))
  // Read the RFC 3986 authority literally. WHATWG URL normalizes DNS and IP
  // spellings, which can change the result of a signed name constraint.
  const authority = /^(?:[a-z][a-z0-9+.-]*:)?\/\/([^/?#]*)/i.exec(uri)?.[1]
  if (!authority) return ''
  const hostPort = authority.slice(authority.lastIndexOf('@') + 1)
  const m = /^(\[[0-9a-f:.]+\]|[^:[\]%]*)(?::[0-9]*)?$/i.exec(hostPort)
  check(m)
  return domain(m[1])
}

function ipLiteral(s: string) {
  return s.startsWith('[') || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(s)
}

function readName(v: Der, subtree: boolean): Name | undefined {
  if (v.tag === 0x87) {
    const b = v.body
    check(subtree ? b.length === 8 || b.length === 32 : b.length === 4 || b.length === 16)
    if (subtree) {
      let zero = false
      for (const byte of b.subarray(b.length / 2)) {
        for (let bit = 128; bit >= 1; bit /= 2) {
          if (byte & bit) check(!zero)
          else zero = true
        }
      }
    }
    return { tag: v.tag, text: '', ip: b }
  }
  if (![0x81, 0x82, 0x86].includes(v.tag)) return
  check(v.body.every(b => b < 128))
  let text = new TextDecoder().decode(v.body)
  if (subtree) {
    if (v.tag === 0x81 && text.includes('@')) mailbox(text)
    else text = domain(text, true)
    if (v.tag === 0x86) check(!ipLiteral(text) && !text.includes(':'))
  } else if (v.tag === 0x86) text = uriHost(text)
  return { tag: v.tag, text, ip: v.body }
}

export function subjectAltNames(v: Der): Name[] {
  return fields(v).map(n => readName(n, false)).filter((n): n is Name => !!n)
}

export function nameConstraints(v: Der): NameConstraints {
  const result: NameConstraints = { permitted: [], excluded: [], unhandled: false }
  let lastTag = 0x9f
  for (const group of fields(v, 0x30, 1, 2)) {
    check((group.tag === 0xa0 || group.tag === 0xa1) && group.tag > lastTag)
    lastTag = group.tag
    for (const subtree of fields(group, group.tag, 1)) {
      const [base] = fields(subtree, 0x30, 1, 1)
      const name = readName(base, true)
      if (!name) result.unhandled = true
      else (group.tag === 0xa0 ? result.permitted : result.excluded).push(name)
    }
  }
  return result
}

function ipv4Mapped(b: Uint8Array) {
  return b.length === 16 && b.subarray(0, 10).every(n => n === 0) && b[10] === 255 && b[11] === 255
}
function matchesIP(ip: Uint8Array, range: Uint8Array) {
  let network = range.subarray(0, range.length / 2), mask = range.subarray(range.length / 2)
  if (ipv4Mapped(ip)) ip = ip.subarray(12)
  if (ipv4Mapped(network)) { network = network.subarray(12); mask = mask.subarray(12) }
  return network.length === ip.length && network.every((b, i) => ((b ^ ip[i]) & mask[i]) === 0)
}

export function permitsNames(nc: NameConstraints, names: Name[], budget: { remaining: number }): boolean {
  for (const name of names) {
    const email = name.tag === 0x81 ? mailbox(name.text) : undefined
    const host = domain(email?.[1] ?? name.text)
    if (name.tag === 0x86) check(host && !ipLiteral(host))
    function matches(rule: Name, exclude: boolean) {
      if (name.tag === 0x87) return matchesIP(name.ip, rule.ip)
      const s = rule.text
      if (email && s.includes('@')) {
        const [local, suffix] = mailbox(s)
        return local === email[0] && suffix === host
      }
      if (!s || host === s || host.endsWith(s.startsWith('.') ? s : '.' + s)) return true
      // An excluded host inside a wildcard SAN also rules out that wildcard.
      return exclude && host.startsWith('*') && s.includes('.') && host.includes('.') &&
        host.slice(host.indexOf('.')) === s.slice(s.indexOf('.'))
    }
    let limited = false, allowed = false
    for (const rule of nc.excluded) {
      check(--budget.remaining >= 0)
      if (rule.tag === name.tag && matches(rule, true)) return false
    }
    for (const rule of nc.permitted) {
      check(--budget.remaining >= 0)
      if (rule.tag !== name.tag) continue
      limited = true
      if (matches(rule, false)) { allowed = true; break }
    }
    if (limited && !allowed) return false
  }
  return true
}
