// `.tcsig` signatures made with grants, for this library and the Go CLI. Like the agreement
// generator, it never loads the implementation under test. Pass --check to compare only.
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { issueToken, rootsBase64 } from './agreement-vector-tsa.mjs'
import { a, b, b64, d, DAY, del, e, grantOf, hash, iso, key, pretty, raw, signed, stable, start, stateOf } from './gen-agreement-vectors.mjs'

const document = new URL('../test/auth/file-sign.json', import.meta.url)
const text = 'contract\n', now = start + 60_000
const file = { name: 'contract.txt', dataBase64: b64(text) }
const cases = []
const fileGrant = (root, leaf, more = {}) => grantOf(root, leaf, { use: 'file-sign', act: ['sign'], exp: start + 7 * DAY, ...more })
const sign = (k, extra = {}, at = start) => signed(k, { type: 'tc-sign:signature', v: 1, fromId: k.did,
  file: { name: file.name, size: text.length, sha256: hash(text) }, signedAt: iso(at), ...extra })
const token = (wire, at) => ({ timestampBase64: issueToken(hash(stable(wire)), iso(at)), rootsBase64 })

// A grant refused for its form has no fields to report.
const malformed = ['schema', 'size', 'rel', 'lifetime']
/** `error` is the expected code, `reason` the failed grant check. The verifier expects Alice unless told otherwise. */
function add(id, wire, { error, reason, notices = [], ...input } = {}) {
  const { grant, delegation, fromId } = wire
  const ok = !error
  const root = grant?.iss ?? delegation?.root
  const both = grant && delegation
  const trusted = grant ? !reason && !both : !!delegation && input.allowLegacyDelegation === true
  cases.push({ id, description: id.replaceAll('-', ' '),
    input: { signature: pretty(wire), file, nowMs: now, expect: a.did, ...input },
    expected: { status: ok ? 'verified' : 'invalid', exitCode: ok ? 0 : 2, errors: ok ? [] : [error], notices,
      signer: trusted ? { id: root, leaf: fromId, root, delegated: true } : { id: fromId, leaf: fromId, delegated: false },
      ...(grant && { grant: { valid: !reason && !both, ...(reason && { reason }),
        ...(!malformed.includes(reason) && { iss: grant.iss, use: grant.use, nbf: iso(grant.nbf), exp: iso(grant.exp) }) } }),
      ...(delegation && { delegation: { legacy: true, valid: trusted, iat: delegation.iat, exp: delegation.exp } }) } })
}
const unchecked = ['revocation-unchecked']
const bad = reason => ({ error: 'invalid-grant', reason })
const g = fileGrant(a, d), viaGrant = sign(d, { grant: g })
const current = stateOf(a, [d]), fresh = { states: [raw(current)] }

add('direct', sign(a))
add('grant', viaGrant, { notices: unchecked })
add('grant-expect-leaf', viaGrant, { expect: d.did, notices: unchecked })
add('grant-with-state', viaGrant, fresh)
add('grant-state-24-hours-old', viaGrant, { ...fresh, nowMs: start + DAY })
add('grant-state-older-than-24-hours', viaGrant, { ...fresh, nowMs: start + DAY + 1, notices: unchecked })
add('grant-require-state', viaGrant, { ...fresh, requireState: true })
add('grant-require-state-missing', viaGrant, { requireState: true, ...bad('state-unavailable') })
add('grant-require-state-stale', viaGrant, { ...fresh, requireState: true, nowMs: start + DAY + 1, ...bad('state-stale') })
add('direct-needs-no-state', sign(a), { requireState: true })
add('grant-direct-only', viaGrant, { directOnly: true, error: 'delegation-not-allowed', notices: unchecked })
for (const expect of [a.did, d.did]) {
  const who = expect === a.did ? 'root' : 'leaf'
  add('chat-grant-expect-' + who, sign(d, { grant: grantOf(a, d, { use: 'chat', act: ['post'] }) }), { expect, ...bad('purpose') })
  add('legacy-delegation-expect-' + who, sign(d, { delegation: del(a, d) }), { expect, error: 'legacy-delegation-not-allowed' })
}
add('agreement-grant', sign(d, { grant: grantOf(a, d) }), bad('purpose'))
add('grant-other-holder', sign(e, { grant: g }), bad('audience'))
add('grant-start-skew', sign(d, { grant: g }, start - 120_000), { notices: unchecked })
add('grant-before-start-skew', sign(d, { grant: g }, start - 120_001), bad('time'))
const short = fileGrant(a, d, { exp: start + 1000 })
add('grant-last-millisecond', sign(d, { grant: short }, start + 999), { notices: unchecked })
add('grant-expired', sign(d, { grant: short }, start + 1000), bad('time'))
add('grant-over-14-days', sign(d, { grant: fileGrant(a, d, { exp: start + 14 * DAY + 1 }) }), bad('lifetime'))
add('grant-tampered', sign(d, { grant: { ...g, exp: g.exp + 1 } }), bad('signature'))
add('grant-unknown-field', sign(d, { grant: fileGrant(a, d, { note: 'x' }) }), bad('schema'))
add('grant-with-usage-limit', sign(d, { grant: fileGrant(a, d, { lim: { period: 'day', max_requests: 1 } }) }), bad('limit'))
add('grant-guest', sign(d, { grant: fileGrant(a, d, { rel: 'guest' }) }), bad('rel'))
add('grant-from-device', sign(e, { grant: fileGrant(d, e, { par: g }) }), bad('rel'))
add('grant-over-8192-bytes', sign(d, { grant: fileGrant(a, d, { note: 'x'.repeat(8192) }) }), bad('size'))
add('grant-other-verifier', sign(d, { grant: fileGrant(a, d, { to: [b.did] }) }), bad('verifier'))
add('grant-named-verifier', sign(d, { grant: fileGrant(a, d, { to: [b.did] }) }), { verifier: b.did, notices: unchecked })
add('grant-and-delegation', sign(d, { grant: g, delegation: del(a, d) }), { error: 'invalid-grant', notices: unchecked })

const legacy = sign(d, { delegation: del(a, d) }), allow = { allowLegacyDelegation: true }
add('legacy-allowed', legacy, { ...allow, notices: ['legacy-delegation'] })
add('legacy-allowed-direct-only', legacy, { ...allow, directOnly: true, error: 'delegation-not-allowed', notices: ['legacy-delegation'] })
add('chat-grant-with-legacy-allowed', sign(d, { grant: grantOf(a, d, { use: 'chat', act: ['post'] }) }), { ...allow, ...bad('purpose') })

const R = start + 30_000
const revoked = stateOf(a, [], { seq: 2, prev: hash(stable(current)), ts: now, revoked: { devices: [{ did: d.did, at: R }], grants: [] } })
const revokedId = stateOf(a, [d], { ts: now, revoked: { devices: [], grants: [{ id: g.id, at: R }] } })
const after = { states: [raw(current), raw(revoked)] }
add('grant-device-revoked', viaGrant, { ...after, ...bad('revoked') })
add('grant-id-revoked', viaGrant, { states: [raw(revokedId)], ...bad('revoked') })
add('grant-device-revoked-in-older-record', viaGrant, { states: [raw(revokedId), raw(current)], ...bad('revoked') })
add('grant-proven-before-revocation', viaGrant, { ...after, ...token(viaGrant, R - 1) })
add('grant-proven-at-revocation', viaGrant, { ...after, ...token(viaGrant, R), ...bad('revoked') })
add('legacy-device-revoked', legacy, { ...allow, ...after, error: 'revoked-without-timestamp', notices: ['legacy-delegation'] })
add('grant-state-conflict', viaGrant, { states: [raw(current), raw(stateOf(a, [d, e]))], ...bad('state-conflict') })
add('direct-state-conflict', sign(a), { states: [raw(current), raw(stateOf(a, [d, e]))], error: 'state-conflict' })
const heir = key('alice-next')
const replaced = { states: [raw(stateOf(a, [d], { next: hash(heir.did) })), raw(stateOf(heir, [], { pred: { root: a.did, at: R } }))] }
add('grant-root-replaced', viaGrant, { ...replaced, ...bad('revoked') })
add('direct-root-replaced', sign(a), { ...replaced, error: 'root-retired' })
add('direct-proven-before-root-replaced', sign(a), { ...replaced, ...token(sign(a), R - 1) })
add('direct-unproven-successor', sign(a), { states: [raw(current), replaced.states[1]] })

cases.push({ id: 'invalid-state-input', description: 'a bad state record is an input error',
  input: { signature: pretty(sign(a)), file, nowMs: now, states: [raw({ ...current, seq: 2 })] },
  expected: { status: 'error', exitCode: 1, diagnostic: 'invalid-state' } })

assert.equal(new Set(cases.map(c => c.id)).size, cases.length)
const bytes = Buffer.from(JSON.stringify({ version: 1, category: 'file-sign',
  seedDerivation: 'Ed25519 seed = SHA-256(UTF-8(seedLabel)); test keys only', cases }, null, 2) + '\n')
if (process.argv[2] === '--check') assert.ok(bytes.equals(readFileSync(document)), 'file-sign.json differs')
else writeFileSync(document, bytes)
