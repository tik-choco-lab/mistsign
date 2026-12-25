// Node built-ins only. The generator never loads the implementation under test.
import assert from 'node:assert/strict'
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { resolve } from 'node:path'
import { issueToken, rootsBase64 } from './agreement-vector-tsa.mjs'

export const hash = x => createHash('sha256').update(x).digest('hex')
export const b64 = x => Buffer.from(x).toString('base64')
export const raw = JSON.stringify
export function stable(x, indent = null, level = 0) {
  if (x === null || typeof x !== 'object') return raw(x)
  const array = Array.isArray(x)
  const keys = Object.keys(x)
  if (!array) keys.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
  const pad = n => indent === null ? '' : '\n' + ' '.repeat(indent * n)
  const items = keys.map(k => (array ? '' : raw(k) + (indent === null ? ':' : ': ')) + stable(x[k], indent, level + 1))
  return (array ? '[' : '{') + (keys.length ? pad(level + 1) + items.join(',' + pad(level + 1)) + pad(level) : '') + (array ? ']' : '}')
}
export const pretty = x => stable(x, 2) + '\n'
const id = x => 'sha256:' + hash(stable(x))
export function key(name) {
  const seedLabel = 'mistsign-vector/' + name
  const priv = createPrivateKey({ key: Buffer.from('302e020100300506032b657004220420' + hash(seedLabel), 'hex'), type: 'pkcs8', format: 'der' })
  const pub = createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32)
  let n = BigInt('0xed01' + pub.toString('hex')), s = ''
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  while (n) { s = alphabet[Number(n % 58n)] + s; n /= 58n }
  return { priv, did: 'did:key:z' + s, seedLabel }
}
export const [a, b, c, d, e] = ['alice', 'bob', 'carol', 'device-1', 'device-2'].map(key)
const P = 'mistsign:agreement', D = P + '-decision', B = P + '-bundle'
export const start = Date.UTC(2026, 11, 2), now = start + 86400_000, end = start + 8 * 86400_000
export const iso = ms => new Date(ms).toISOString()
const subject = { id: 'report', name: 'report.txt', size: 5, sha256: hash('hello'), mediaType: 'text/plain', inlineBase64: b64('hello') }
const proposal = { type: P, v: 1, nonce: '00112233445566778899aabbccddeeff', purpose: 'mistsign:collaboration-approval',
  createdAt: iso(start), expiresAt: iso(end), proposer: a.did, subjects: [subject],
  terms: { mode: 'inline', mediaType: 'text/plain', text: 'Approve publication of the report.' },
  parties: [{ did: a.did, role: 'author', displayName: 'Alice' }, { did: b.did, role: 'reviewer', displayName: 'Bob' }],
  formation: { mode: 'all' }, timePolicy: 'self-declared-ok' }
const signData = (key, x) => sign(null, Buffer.from(stable(x)), key.priv).toString('base64url')
export const signed = (k, x) => ({ ...x, signature: signData(k, x) })
function decision(p, k, choice = 'accept', ms = start + 60_000, extra = {}) {
  return signed(k, { type: D, v: 1, agreementId: id(p), party: extra.grant?.iss ?? extra.delegation?.root ?? k.did, fromId: k.did,
    decision: choice, signedAt: iso(ms), ...extra })
}
const bundle = (p, decisions = [], extra = {}) => ({ type: B, v: 1, agreementId: id(p), proposal: p, decisions, ...extra })
const without = (x, key) => Object.fromEntries(Object.entries(x).filter(([k]) => k !== key))
export const del = (root, leaf, iat = start, exp = end) => {
  const fields = { v: 1, root: root.did, leaf: leaf.did, iat: iso(iat), exp: iso(exp) }
  return { ...fields, sig: signData(root, fields) }
}
export const DAY = 86400_000
const signRecord = (domain, root, x) => ({ ...x, sig: sign(null, Buffer.from(domain + '\n' + stable(x)), root.priv).toString('base64url') })
// Protocol Grant v1 and state record v1 (protocol docs/plans/auth).
export const grantOf = (root, leaf, more = {}) => signRecord('mist-grant/v1', root, { t: 'mist-grant', v: 1, id: '10'.repeat(16),
  iss: root.did, aud: leaf.did, rel: 'device', use: 'agreement', act: ['accept'], res: '*', nbf: start, exp: start + DAY, par: null, ...more })
export const stateOf = (root, devices, more = {}) => signRecord('mist-state/v1', root, { t: 'mist-state', v: 1, root: root.did, seq: 1,
  ts: start, prev: null, next: null, pred: null,
  devices: devices.map(k => ({ did: k.did, kind: 'native', added: start })).sort((x, y) => x.did < y.did ? -1 : 1),
  revoked: { devices: [], grants: [] }, ...more })
const record = stateOf(a, [d, e])
// The decision signs the digest of the record, and the bundle carries the record itself.
const via = (grant, state = record) => ({ grant, stateDigest: hash(stable(state)) })
const states = { states: [record] }
const revoke = (root, leaf, at) => signed(root, { type: 'tc-sign:revocation', v: 1, fromId: root.did,
  issuedAt: iso(end), revoked: [{ leaf: leaf.did, revokedAt: iso(at) }] })
const extension = data => ({ 'com.example.data': { v: 1, data } })
const extraParty = { did: c.did, role: 'reviewer' }
const one = { ...proposal, formation: { mode: 'threshold', minAccept: 1 } }
const three = { ...proposal, parties: [...proposal.parties, extraParty], formation: { mode: 'threshold', minAccept: 2 } }
const roles = { ...three, formation: { mode: 'roles', required: { reviewer: 2 } } }
const alice = decision(proposal, a), bob = decision(proposal, b, 'accept', start + 120_000)
const main = bundle(proposal, [alice, bob])
assert.equal(id(proposal), 'sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6')
assert.equal(alice.signature, '-fn75wHXDp2QKx0PnLEc06MykCEJXoeZKzDlA1sEO1S2gmjLw5DYsYu2VRNytIYr_ez9LBOG2eJmqo6eB_TdCA')
assert.equal(id(alice), 'sha256:5fd030eacb8233422e6ee209cd61dce1f4b1a360f6901f43e69f8bef370355b7')
const document = new URL('../test/agreement/agreement.json', import.meta.url)

export function generate() {
  const cases = []
  const add = (id, input, expected, description = id.replaceAll('-', ' ')) => cases.push({ id, description, input, expected })
  function prop(name, p, canonical = p) {
    add(name, { mode: 'proposal', proposal: typeof p === 'string' ? p : raw(p) },
      { valid: true, canonical: stable(canonical), agreementId: id(canonical) })
  }
  function badProp(name, p, errorCode) {
    add(name, { mode: 'proposal', proposal: typeof p === 'string' ? p : raw(p) }, { valid: false, errorCode })
  }
  function verifyCase(name, wire, status, result = {}, policy = {}) {
    add(name, { mode: 'verify', bundle: raw(wire), nowMs: now, ...policy }, { status, result })
  }
  const fail = (name, wire, code, status = 'invalid', opts = {}) => verifyCase(name, wire, status, { errors: [code] }, opts)
  const accepted = n => ({ counts: { accepted: n } })
  const outcome = (choice, exclusions = [], rest = {}) => ({
    decisionId: id(choice), eligible: !exclusions.length, exclusions: exclusions.sort(), ...rest })
  const results = (...ds) => ({ decisions: ds.sort((x, y) => x.decisionId < y.decisionId ? -1 : 1) })
  const trimmed = { ...subject }; delete trimmed.inlineBase64
  const external = { ...one, subjects: [trimmed], terms: { mode: 'subject', subjectId: 'report' } }

  prop('proposal-id-basic', proposal)
  prop('proposal-crlf-key-order', JSON.stringify(Object.fromEntries(Object.entries(proposal).reverse()), null, 3).replaceAll('\n', '\r\n'), proposal)
  const data = JSON.parse('{"𐀀":1,"\\ue000":2,"10":10,"2":2,"__proto__":{"safe":true}}')
  data.text = 'e\u0301\u2028\u2029<>&/'
  data.bounds = [Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]
  prop('canonical-unicode-numeric-proto-safe-integers', { ...proposal, extensions: extension(data) })
  prop('proposal-null-extension-data', { ...proposal, extensions: extension(null) })
  prop('proposal-optional-omitted', without(proposal, 'proposer'))
  prop('proposal-nonce-changed', { ...proposal, nonce: 'f'.repeat(32) })
  prop('proposal-party-order', { ...proposal, parties: [...proposal.parties].reverse() })
  prop('proposal-display-name-changed', { ...proposal, parties: [{ ...proposal.parties[0], displayName: 'ALICE' }, proposal.parties[1]] })
  const ptext = raw(proposal)
  for (const [name, token] of Object.entries({ negativeZero: '-0', decimal: '1.0', exponent: '1e0',
    overflow: '9007199254740992', underflow: '-9007199254740992' })) badProp('strict-number-' + name, ptext.replace('"v":1', '"v":' + token), 'invalid-number')
  badProp('duplicate-escaped-key', ptext.replace('"v":1', '"v":1,"\\u0076":1'), 'duplicate-key')
  badProp('duplicate-nested-role', raw(roles).replace('"reviewer":2', '"reviewer":1,"review\\u0065r":2'), 'duplicate-key')
  badProp('strict-bom', '\ufeff' + ptext, 'invalid-json')
  badProp('strict-surrogate', ptext.replace('Alice', '\\ud800'), 'invalid-surrogate')
  add('strict-invalid-utf8', { mode: 'proposal', proposalBase64: '/w==' }, { valid: false, errorCode: 'invalid-utf8' })
  badProp('strict-depth', '['.repeat(129) + '0' + ']'.repeat(129), 'resource-limit')
  badProp('proposal-raw-byte-limit', ptext.padEnd((1 << 20) + 1), 'document-too-large')
  for (const [name, patch, code] of [
    ['unknown-type', { type: 'example:agreement' }, 'unsupported-type'], ['unknown-version', { v: 2 }, 'unsupported-version'],
    ['unexpected-field', { formed: true }, 'invalid-format'], ['null-proposer', { proposer: null }, 'invalid-did'],
    ['duplicate-party', { parties: [proposal.parties[0], proposal.parties[0]] }, 'duplicate-party'],
    ['no-parties', { parties: [] }, 'invalid-format'], ['too-many-parties', { parties: Array(257).fill(null) }, 'resource-limit'],
    ['too-many-subjects', { subjects: Array(257).fill(null) }, 'resource-limit'],
    ['duplicate-subject', { subjects: [subject, subject] }, 'duplicate-subject'],
    ['unknown-role', { formation: { mode: 'roles', required: { buyer: 1 } } }, 'invalid-formation'],
    ['empty-roles', { formation: { mode: 'roles', required: {} } }, 'invalid-formation'],
    ['threshold-zero', { formation: { mode: 'threshold', minAccept: 0 } }, 'invalid-formation'],
    ['threshold-above-n', { formation: { mode: 'threshold', minAccept: 3 } }, 'invalid-formation'],
    ['roles-above-n', { formation: { mode: 'roles', required: { author: 2 } } }, 'invalid-formation'],
    ['terms-reference', { terms: { mode: 'subject', subjectId: 'missing' } }, 'invalid-reference'],
    ['deadline-not-after-creation', { expiresAt: proposal.createdAt }, 'invalid-time'],
    ['impossible-date', { createdAt: '2026-02-30T00:00:00.000Z' }, 'invalid-time'],
    ['year-zero', { createdAt: '0000-01-01T00:00:00.000Z' }, 'invalid-time'],
    ['revision-invalid-id', { supersedes: 'self' }, 'invalid-reference'],
    ['inline-size', { subjects: [{ ...subject, size: 6 }] }, 'content-mismatch'],
    ['inline-digest', { subjects: [{ ...subject, sha256: hash('HELLO') }] }, 'content-mismatch'],
    ['base64-trailing-bits', { subjects: [{ ...subject, inlineBase64: 'aGVsbG9=' }] }, 'invalid-format'],
    ['critical-missing', { criticalExtensions: ['com.example.data'] }, 'invalid-format'],
    ['critical-unknown', { extensions: extension({}), criticalExtensions: ['com.example.data'] }, 'unsupported-critical-extension'],
    ['critical-unknown-version', { extensions: { 'com.example.data': { v: 2, data: null } }, criticalExtensions: ['com.example.data'] }, 'unsupported-critical-extension'],
  ]) badProp(name, { ...proposal, ...patch }, code)

  const g = del(a, d), grant = grantOf(a, d)
  for (const [name, leaf, extra, choice] of [['direct-accept', a, {}, 'accept'], ['delegated-reject', d, via(grant), 'reject'],
    ['direct-withdraw', b, { comment: 'withdraw\nnow', extensions: extension(data) }, 'withdraw']]) {
    const wire = decision(proposal, leaf, choice, start + 60000, extra)
    add(name, { mode: 'decision', proposal: ptext, seedLabel: leaf.seedLabel, signedAtMs: start + 60000, party: wire.party,
      decision: choice, ...without(extra, 'stateDigest'), ...(extra.grant && { state: raw(record) }) }, { valid: true, payload: stable(without(wire, 'signature')), signatureDocument: pretty(wire),
      decisionId: id(wire), timestampDigestHex: id(wire).slice(7), party: wire.party, leaf: leaf.did })
  }
  for (const [name, doc, code] of [
    ['decision-reused-signature', { ...alice, signature: bob.signature }, 'signature-mismatch'],
    ['decision-replaced-choice', { ...alice, decision: 'withdraw' }, 'signature-mismatch'],
    ['decision-swapped-party', { ...alice, party: b.did }, 'party-mismatch'],
    ['decision-wrong-from-id', { ...alice, fromId: c.did }, 'party-mismatch'],
    ['decision-unlisted', decision(proposal, c), 'party-unlisted'],
    ['decision-replay-id', decision(one, a), 'decision-agreement-mismatch'],
    ['decision-wrong-type', { ...alice, type: 'tc-sign:signature' }, 'invalid-format'],
    ['decision-wrong-version', { ...alice, v: 2 }, 'unsupported-version'],
    ['decision-padded-signature', { ...alice, signature: alice.signature + '==' }, 'signature-mismatch'],
    ['decision-no-signature', without(alice, 'signature'), 'missing-signature'],
    ['decision-extra-delegation-field', decision(proposal, d, 'accept', start, { delegation: { ...g, extra: 1 } }), 'invalid-format'],
    ['decision-leaf-binding', decision(proposal, e, 'accept', start, { delegation: g }), 'party-mismatch'],
    ['decision-grant-binding', decision(proposal, e, 'accept', start, via(grant)), 'party-mismatch'],
    ['decision-grant-without-state', decision(proposal, d, 'accept', start, { grant }), 'invalid-format'],
    ['decision-state-without-grant', decision(proposal, a, 'accept', start, { stateDigest: hash(stable(record)) }), 'invalid-format'],
    ['decision-grant-and-delegation', decision(proposal, d, 'accept', start, { ...via(grant), delegation: g }), 'invalid-format'],
    ['decision-oversized-grant', decision(proposal, d, 'accept', start, via({ ...grant, res: 'x'.repeat(8192) })), 'resource-limit'],
    ['decision-critical', decision(proposal, a, 'accept', start, { extensions: extension(null), criticalExtensions: ['com.example.data'] }), 'unsupported-critical-extension'],
  ]) add(name, { mode: 'decision', proposal: ptext, decisionDocument: raw(doc), nowMs: now }, { valid: false, errorCode: code })
  add('signer-returns-other-key', { mode: 'decision', proposal: ptext, seedLabel: a.seedLabel, signerSeedLabel: b.seedLabel,
    signedAtMs: start, decision: 'accept', party: a.did }, { valid: false, errorCode: 'signature-mismatch' })

  const directNotices = ['identity-unchecked', 'self-declared-time']
  const directResult = vote => outcome(vote, [], { decision: 'accept', party: vote.party, fromId: vote.fromId,
    signatureValid: true, time: { source: 'self-declared', status: 'none', at: vote.signedAt, rejectedTokens: [] },
    identity: { checked: false }, revocationNotices: [], notices: directNotices })
  const count = n => ({ total: n, accepted: n, negative: 0, unanswered: 0 })
  verifyCase('all-formed', main, 'formed', { status: 'formed', agreementId: id(proposal), evaluatedAt: iso(now), deadlinePassed: false,
    counts: count(2), roleCounts: { author: count(1), reviewer: count(1) }, missingRequirements: 0,
    parties: [alice, bob].map((v, i) => ({ did: v.party, role: proposal.parties[i].role, vote: 'accepted',
      decisionIds: [id(v)], negatives: [], conflict: false })), ...results(directResult(alice), directResult(bob)),
    timeAssurance: 'self-declared', identityAssurance: 'unchecked', contents: [{ subjectId: 'report', status: 'verified' }],
    contentStatus: 'verified', errors: [], notices: directNotices })
  verifyCase('all-pending', bundle(proposal, [alice]), 'pending', { ...accepted(1), missingRequirements: 1 })
  fail('bundle-party-tamper', { ...main, proposal: { ...proposal, parties: three.parties } }, 'agreement-id-mismatch')
  fail('bundle-substitution-new-id', bundle(three, [alice]), 'decision-agreement-mismatch')
  const device1 = decision(proposal, d, 'accept', start, via(grant))
  const device2 = decision(proposal, e, 'accept', start, via(grantOf(a, e)))
  verifyCase('root-two-leaves-retransmitted', bundle(proposal, [device2, device1, alice, device1, alice], states), 'pending',
    { ...accepted(1), ...results(outcome(alice), outcome(device1), outcome(device2)) })
  for (const [name, p, votes, status, n] of [
    ['threshold-at-minimum', three, [[a], [b], [c, 'reject']], 'formed', 2],
    ['threshold-still-possible', three, [[a], [b, 'reject']], 'pending', 1],
    ['threshold-impossible', three, [[a], [b, 'reject'], [c, 'withdraw']], 'rejected', 1],
    ['roles-unrequired-negative', roles, [[a, 'reject'], [b], [c]], 'formed', 2],
    ['roles-one-missing', roles, [[a], [b]], 'pending', 2],
    ['roles-impossible', roles, [[a], [b], [c, 'reject']], 'rejected', 2],
    ['roles-multiple-minima', { ...three, formation: { mode: 'roles', required: { author: 1, reviewer: 1 } } }, [[b], [c]], 'pending', 2],
  ]) verifyCase(name, bundle(p, votes.map(([k, choice]) => decision(p, k, choice))), status, accepted(n))
  const withdraw = decision(proposal, a, 'withdraw', start)
  const reject = decision(proposal, a, 'reject', start + 1000)
  for (const [i, votes] of [[alice, reject, withdraw], [alice, withdraw, reject], [reject, alice, withdraw],
    [reject, withdraw, alice], [withdraw, alice, reject], [withdraw, reject, alice]].entries()) {
    verifyCase('conflict-permutation-' + (i + 1), bundle(proposal, [...votes, bob]), 'rejected',
      { counts: { accepted: 1, negative: 1 }, parties: [{ did: a.did, conflict: true, negatives: ['reject', 'withdraw'] }, { did: b.did }] })
  }
  const revoked = revoke(a, d, start + 90_000)
  const neg = decision(proposal, d, 'withdraw', start, via(grant))
  verifyCase('revoked-negative-recomputed', bundle(proposal, [neg, alice, bob], { revocations: [revoked], ...states }), 'formed',
    results(outcome(neg, ['revoked-without-timestamp']), outcome(alice), outcome(bob)))
  // A legacy delegation never counts, valid or not, and never falls back to the leaf itself.
  for (const [name, delegation] of [['legacy-delegation', g], ['legacy-delegation-bad-signature', { ...g, sig: bob.signature }]]) {
    const vote = decision(one, d, 'accept', start, { delegation })
    verifyCase(name, bundle(one, [vote], states), 'pending', results(outcome(vote, ['legacy-delegation'], { delegation: { root: a.did, valid: false } })))
  }
  const legacyVote = decision(one, d, 'accept', start, { delegation: g })
  verifyCase('legacy-delegation-still-revoked', bundle(one, [legacyVote], { revocations: [revoked] }), 'pending',
    results(outcome(legacyVote, ['legacy-delegation', 'revoked-without-timestamp'])))
  fail('legacy-delegation-cannot-be-allowed', main, 'invalid-policy', 'error', { allowLegacyDelegation: true })
  const follow = (previous, seq, ts, devices, more = {}) => stateOf(a, devices, { seq, ts, prev: hash(stable(previous)), ...more })
  // Issued more than the 5-minute skew after the decision, so that the earlier record is the one in force.
  const next = follow(record, 2, start + 600_000, [e], { revoked: { devices: [{ did: d.did, at: start + 60_000 }], grants: [] } })
  const heir = key('alice-next'), promised = stateOf(a, [d], { next: hash(heir.did) })
  const inherited = stateOf(heir, [], { pred: { root: a.did, at: start + 60_000 } })
  // The newest record is fine in both cases below, but the decision signed the older one.
  const renewed = follow(record, 2, start + DAY, [d, e])
  const withoutDevice = stateOf(a, [e]), added = follow(withoutDevice, 2, start + 600_000, [d, e])
  for (const [name, dd, ms, reason, held = [record], signedState = record, policy = {}] of [
    ['grant-accept', grant, start, null],
    ['grant-for-this-agreement', grantOf(a, d, { res: id(one) }), start, null],
    ['grant-for-other-agreement', grantOf(a, d, { res: id(proposal) }), start, 'resource'],
    ['grant-for-chat', grantOf(a, d, { use: 'chat', act: ['post'], exp: start + 14 * DAY }), start, 'purpose'],
    ['grant-for-file-sign', grantOf(a, d, { use: 'file-sign', act: ['sign'] }), start, 'purpose'],
    ['grant-nbf-minus-skew', grant, start - 120_000, null], ['grant-nbf-minus-skew-outside', grant, start - 120_001, 'time'],
    ['grant-last-millisecond', grant, start + DAY - 1, null], ['grant-expired', grant, start + DAY, 'time'],
    ['grant-over-24-hours', grantOf(a, d, { exp: start + DAY + 1 }), start, 'lifetime'],
    ['grant-bad-signature', { ...grant, sig: bob.signature }, start, 'signature'],
    ['grant-unknown-field', grantOf(a, d, { note: 'x' }), start, 'schema'],
    ['grant-with-usage-limit', grantOf(a, d, { lim: { period: 'day', max_requests: 1 } }), start, 'limit'],
    ['grant-with-parent', grantOf(a, d, { par: grantOf(b, a) }), start, 'rel'],
    ['grant-guest', grantOf(a, d, { rel: 'guest' }), start, 'rel'],
    ['grant-other-verifier', grantOf(a, d, { to: [b.did] }), start, 'verifier'],
    ['grant-named-verifier', grantOf(a, d, { to: [b.did] }), start, null, [record], record, { verifier: b.did }],
    ['grant-state-missing', grant, start, 'state-unavailable', []],
    ['grant-signed-state-missing', grant, start, 'state-unavailable', [record], next],
    ['grant-state-too-old', grantOf(a, d, { nbf: start + DAY, exp: start + 2 * DAY }), start + DAY + 1, 'state-stale'],
    ['grant-state-from-later', grant, start, 'state-unavailable', [stateOf(a, [d], { ts: start + 300_001 })], stateOf(a, [d], { ts: start + 300_001 })],
    ['grant-device-unlisted', grant, start, 'device-unlisted', [stateOf(a, [e])], stateOf(a, [e])],
    ['grant-state-conflict', grant, start, 'state-conflict', [record, stateOf(a, [d])]],
    ['grant-revoked-device', grant, start, 'revoked', [record, next]],
    ['grant-revoked-id', grant, start, 'revoked', [stateOf(a, [d], { revoked: { devices: [], grants: [{ id: grant.id, at: start }] } })]],
    // Only parties' records belong in a bundle, so the verifier supplies the successor's.
    ['grant-root-replaced', grant, start, 'revoked', [promised], promised, { states: [raw(inherited)] }],
    ['grant-signed-state-too-old', grantOf(a, d, { nbf: start + DAY, exp: start + 2 * DAY }), start + DAY + 1, 'state-stale', [record, renewed]],
    ['grant-signed-state-without-device', grant, start + 600_000, 'device-unlisted', [withoutDevice, added], withoutDevice],
  ]) {
    const vote = decision(one, d, 'accept', ms, via(dd, signedState))
    verifyCase(name, bundle(one, [vote], held.length ? { states: held } : {}), reason ? 'pending' : 'formed',
      results(outcome(vote, reason ? ['invalid-grant'] : [],
        { grant: { valid: !reason, iss: a.did, ...(reason && { reason }) } })), policy)
  }
  const directVote = decision(one, a, 'accept', start)
  verifyCase('direct-state-conflict', bundle(one, [directVote], { states: [record, stateOf(a, [d])] }), 'pending',
    results(outcome(directVote, ['signer-stopped'])))
  verifyCase('direct-root-replaced', bundle(one, [directVote], { states: [promised] }), 'pending',
    results(outcome(directVote, ['signer-stopped'])), { states: [raw(inherited)] })
  verifyCase('direct-unproven-successor', bundle(one, [directVote], states), 'formed', accepted(1), { states: [raw(inherited)] })
  const viaGrant = decision(one, d, 'accept', start, via(grant))
  verifyCase('state-from-verifier', bundle(one, [viaGrant]), 'formed', accepted(1), { states: [raw(record)] })
  fail('bundle-bad-state', { ...main, states: [{ ...record, sig: bob.signature }] }, 'invalid-state')
  fail('bundle-state-from-future', { ...main, states: [stateOf(a, [d], { ts: now + 300_001 })] }, 'invalid-state')
  fail('bundle-state-of-stranger', { ...main, states: [stateOf(c, [e])] }, 'attachment-target-mismatch')
  fail('local-bad-state', main, 'invalid-state', 'error', { states: ['{}'] })
  verifyCase('revoked-by-other-root', bundle(one, [viaGrant], { revocations: [revoke(b, d, start)], ...states }),
    'formed', { notices: ['identity-unchecked', 'revocation-reported-by-other-root', 'self-declared-time'] })
  fail('bundle-bad-revocation', { ...main, revocations: [{ ...revoked, signature: bob.signature }] }, 'invalid-revocation')
  fail('local-bad-revocation', main, 'invalid-revocation', 'error', { revocations: ['{}'] })
  const delegated = viaGrant
  const single = bundle(one, [delegated], states)
  verifyCase('direct-only', single, 'pending', results(outcome(delegated, ['delegation-not-allowed'])), { directOnly: true })
  for (const [name, line, reason] of [
    ['signer-legacy-types', 'Local root ', 'signer-type-mismatch'],
    ['signer-needs-root', 'Local types="' + D + '" ', 'signer-root-required'],
    ['signer-period-after', 'Local root,valid-after=' + iso(start + 1) + ',types="' + D + '" ', 'signer-outside-period'],
    ['signer-period-before', 'Local root,valid-before=' + iso(start - 1) + ',types="' + D + '" ', 'signer-outside-period'],
    ['signer-boundary-local-name', 'Local root,valid-before=' + iso(start) + ',valid-after=' + iso(start) + ',types="' + D + '" ', null],
  ]) verifyCase(name, single, reason ? 'pending' : 'formed', results(outcome(delegated, reason ? [reason] : [],
    { identity: reason ? { checked: false } : { checked: true, name: 'Local' } })), { signers: line + a.did })
  verifyCase('leaf-row-cannot-authenticate-root', single, 'pending', results(outcome(delegated, ['signer-unlisted'])),
    { signers: 'Leaf types="' + D + '" ' + d.did })
  fail('invalid-local-signers', main, 'invalid-signers', 'error', { signers: 'garbage' })
  fail('expected-id-mismatch', main, 'expect-mismatch', 'invalid', { expectedAgreementId: id(one) })
  fail('expected-parties-mismatch', main, 'expect-mismatch', 'invalid', { expectedParties: [{ did: a.did, role: 'reviewer' }] })
  fail('purpose-not-allowed', main, 'purpose-not-allowed', 'invalid', { allowedPurposes: [] })
  verifyCase('expected-party-set-order', main, 'formed', accepted(2), { expectedParties: proposal.parties.map(({ did, role }) => ({ did, role })).reverse() })
  verifyCase('missing-content', bundle(external, [decision(external, a)]), 'formed', { contentStatus: 'missing' })
  const attachment = { subjectId: 'report', dataBase64: b64('hello') }
  verifyCase('local-content-verified', bundle(external), 'pending', { contentStatus: 'verified' }, { contents: [attachment] })
  verifyCase('attached-content-verified', bundle(external, [], { contents: [attachment] }), 'pending', { contentStatus: 'verified' })
  fail('required-content-missing', bundle(external), 'missing-content', 'error', { requireContent: true })
  fail('local-content-mismatch', main, 'content-mismatch', 'invalid', { contents: [{ ...attachment, dataBase64: b64('HELLO') }] })
  fail('content-target-absent', { ...main, contents: [{ ...attachment, subjectId: 'missing' }] }, 'attachment-target-mismatch')
  fail('duplicate-content-attachment', { ...main, contents: [attachment, attachment] }, 'invalid-format')
  const empty = { ...one, subjects: [{ ...trimmed, size: 0, sha256: hash('') }] }
  verifyCase('empty-content-stream', bundle(empty), 'pending', { contentStatus: 'verified' }, { contents: [{ ...attachment, dataBase64: '' }] })
  const chunk = Buffer.alloc(16384, 0xa5), repetitions = 1025
  const streamHash = createHash('sha256')
  for (let i = 0; i < repetitions; i++) streamHash.update(chunk)
  const large = { ...one, subjects: [{ ...trimmed, size: chunk.length * repetitions, sha256: streamHash.digest('hex') }] }
  verifyCase('stream-larger-than-bundle-limit', bundle(large), 'pending', { contentStatus: 'verified' },
    { requireContent: true, contents: [{ subjectId: 'report', chunkBase64: chunk.toString('base64'), repeat: repetitions }] })
  const proof = { type: 'mistsign:identity-proof', v: 1, target: { kind: 'decision', id: id(alice) }, mediaType: 'text/plain',
    sha256: hash('proof'), dataBase64: b64('proof') }
  verifyCase('proof-no-identity-assurance', { ...main, proofs: [proof] }, 'formed', { identityAssurance: 'unchecked',
    notices: ['identity-unchecked', 'self-declared-time', 'unverified-proof'] })
  fail('proof-target-absent', { ...main, proofs: [{ ...proof, target: { kind: 'proposal', id: id(one) } }] }, 'attachment-target-mismatch')
  fail('proof-digest-mismatch', { ...main, proofs: [{ ...proof, sha256: hash('wrong') }] }, 'content-mismatch')
  const revision = { ...one, supersedes: id(proposal), extensions: extension(null) }
  verifyCase('revision-offline-previous-missing', bundle(revision), 'pending', { notices: ['supersedes-unchecked', 'unknown-noncritical-extension'] })
  verifyCase('revision-with-known-parent', bundle(revision), 'pending', { notices: ['unknown-noncritical-extension'] },
    { previousProposals: { [id(proposal)]: raw(proposal) } })
  fail('revision-wrong-local-parent', bundle(revision), 'invalid-policy', 'error', { previousProposals: { [id(proposal)]: raw(one) } })
  fail('decision-count-before-dedup', { ...main, decisions: Array(2049).fill(null) }, 'resource-limit', 'error')
  fail('oversized-timestamp', { ...main, timestamps: [{ decisionId: id(alice), tokenBase64: Buffer.alloc(65537).toString('base64') }] }, 'resource-limit', 'error')
  for (const [name, ms, evalMs, status, exclusion] of [
    ['now-at-deadline', null, end, 'pending'], ['now-after-deadline', null, end + 1, 'expired'],
    ['signed-at-deadline-arrives-late', end, end + 1000, 'formed'], ['signed-after-deadline', end + 1, end + 1, 'expired', 'decision-after-deadline'],
    ['future-at-skew', now + 300000, now, 'formed'], ['future-outside-skew', now + 300001, now, 'pending', 'future-signed-at'],
  ]) {
    const vote = ms === null ? null : decision(one, a, 'accept', ms)
    verifyCase(name, bundle(one, vote ? [vote] : []), status, vote ? results(outcome(vote, exclusion ? [exclusion] : [])) : { deadlinePassed: evalMs > end }, { nowMs: evalMs })
  }
  verifyCase('negative-before-expired', bundle(proposal, [reject]), 'rejected', { deadlinePassed: true }, { nowMs: end + 1 })
  const stamp = (wire, time, imprint = wire) => ({ decisionId: id(wire), tokenBase64: issueToken(id(imprint).slice(7), time) })
  const late = decision(one, a, 'accept', end)
  const atEnd = stamp(late, iso(end))
  const required = { ...one, timePolicy: 'timestamp-required' }
  const requiredVote = decision(required, a)
  const requiredBundle = bundle(required, [requiredVote])
  const trusted = { timestampCapability: 'rfc3161', rootsBase64 }
  const tokenHash = token => hash(Buffer.from(token.tokenBase64, 'base64'))
  // Expect the actual selected instant, not just a verified flag. The digest of the selected token follows
  // from the bundle, so it is left out here and src/agreement/vectors.test.ts names the token instead.
  const verifiedTime = (at, rejected = []) => ({
    source: 'timestamp', status: 'verified', at: at.replace(/(\.\d*?)0+Z$/, '$1Z').replace('.Z', 'Z'),
    rejectedTokens: rejected.map(tokenHash).sort(),
  })
  const selfDeclared = (vote, status = 'none') => ({
    source: 'self-declared', status, at: vote.signedAt, rejectedTokens: [],
  })
  const stampCase = (name, vote, tokens, evalMs, status, excluded, at, rest = {}, more = {}, rejected = []) => {
    const time = at === undefined
      ? { source: 'none', status: 'invalid', rejectedTokens: [...new Set(tokens.map(tokenHash))].sort() }
      : verifiedTime(at, rejected)
    verifyCase(name, bundle(one, [vote], { timestamps: tokens, ...more }), status,
      { ...results(outcome(vote, excluded, { time, ...rest })), timeAssurance: excluded.length ? 'none' : 'timestamp' },
      { ...trusted, nowMs: evalMs })
  }
  const afterEnd = iso(end).replace('.000Z', '.000000001Z')
  stampCase('tsa-at-deadline', late, [atEnd], end + 1, 'formed', [], iso(end))
  stampCase('tsa-subms-after-deadline', late, [stamp(late, afterEnd)], end + 1, 'expired', ['decision-after-deadline'], afterEnd)
  const onTime = decision(one, a, 'accept', now)
  stampCase('tsa-at-future-skew', onTime, [stamp(onTime, iso(now + 300000))], now, 'formed', [], iso(now + 300000))
  stampCase('tsa-beyond-future-skew', onTime, [stamp(onTime, iso(now + 300000).replace('.000Z', '.000000001Z'))], now, 'pending', ['timestamp-invalid'])
  stampCase('tsa-signed-at-skew', onTime, [stamp(onTime, iso(now - 300000))], now, 'formed', [], iso(now - 300000))
  stampCase('tsa-signed-at-conflict', onTime, [stamp(onTime, iso(now - 300001))], now, 'pending', ['timestamp-time-conflict'], iso(now - 300001))
  stampCase('tsa-hour-late', onTime, [stamp(onTime, iso(now + 3600000))], now + 3600000, 'formed', [], iso(now + 3600000),
    { notices: ['identity-unchecked', 'timestamp-late'] })
  const broken = { decisionId: id(late), tokenBase64: 'MAMCAQE=' }
  stampCase('tsa-malformed', late, [broken], end, 'pending', ['timestamp-invalid'])
  stampCase('tsa-imprint-replayed', late, [stamp(late, iso(end), alice)], end, 'pending', ['timestamp-invalid'])
  stampCase('tsa-select-earliest-good', late, [stamp(late, iso(end + 1)), broken, atEnd, atEnd], end + 1, 'formed', [], iso(end),
    { notices: ['identity-unchecked', 'timestamp-token-rejected'] }, {}, [broken])
  const R = start + 90000
  for (const [name, at, excluded] of [['revoked-at-tsa-equal', iso(R), ['revoked-at-or-after']],
    ['revoked-at-tsa-before', iso(R - 1).replace('999Z', '999999999Z'), []]]) {
    stampCase(name, delegated, [stamp(delegated, at)], now, excluded.length ? 'pending' : 'formed', excluded, at,
      { revocation: { revokedAt: iso(R), beforeRevocation: !excluded.length } }, { revocations: [revoke(a, d, R + 1000), revoked], ...states })
  }
  for (const [name, at, reason] of [['grant-proven-before-revocation', start + 59_999], ['grant-proven-at-revocation', start + 60_000, 'revoked']]) {
    stampCase(name, delegated, [stamp(delegated, iso(at))], now, reason ? 'pending' : 'formed', reason ? ['invalid-grant'] : [], iso(at),
      { grant: { valid: !reason, iss: a.did, ...(reason && { reason }) } }, { states: [record, next] })
  }
  verifyCase('tsa-no-trusted-roots', bundle(one, [late], { timestamps: [atEnd] }), 'formed', results(outcome(late, [], { time: selfDeclared(late, 'unverified') })), { nowMs: end })
  fail('tsa-unsupported-with-roots', bundle(one, [late], { timestamps: [atEnd] }), 'timestamp-unsupported', 'error', { rootsBase64, timestampCapability: 'unsupported' })
  fail('tsa-required-unsupported-empty', bundle(required), 'timestamp-unsupported', 'error', { timestampCapability: 'unsupported' })
  fail('tsa-invalid-local-roots', bundle(one, [late], { timestamps: [atEnd] }), 'invalid-policy', 'error', { rootsBase64: [b64('invalid PEM')] })
  verifyCase('tsa-required-missing', requiredBundle, 'pending', results(outcome(requiredVote, ['timestamp-required'], { time: selfDeclared(requiredVote) })), trusted)
  verifyCase('tsa-required-empty', bundle(required), 'pending', { counts: { accepted: 0 }, timeAssurance: 'none', decisions: [] })
  fail('tsa-attachment-target-absent', { ...main, timestamps: [atEnd] }, 'attachment-target-mismatch')
  const validT = stamp(requiredVote, iso(start + 60_000))
  verifyCase('proposal-requires-verified-time', { ...requiredBundle, timestamps: [validT] }, 'formed',
    { timeAssurance: 'timestamp', ...results(outcome(requiredVote, [], { time: verifiedTime(iso(start + 60_000)) })) },
    { rootsBase64, requireTimestamp: false })
  verifyCase('local-timestamp-required-no-roots', bundle(one, [late], { timestamps: [atEnd] }), 'pending',
    results(outcome(late, ['timestamp-required'], { time: selfDeclared(late, 'unverified') })),
    { requireTimestamp: true, nowMs: end })
  verifyCase('revocation-union-with-local', single, 'pending', results(outcome(delegated, ['revoked-without-timestamp'],
    { revocation: { revokedAt: iso(start) } })), { revocations: [raw(revoked), raw(revoke(a, d, start))] })
  fail('claimed-self-reference', { ...main, proposal: { ...proposal, supersedes: main.agreementId } }, 'agreement-id-mismatch')
  const deadlineToken = stamp(device1, iso(start))
  const fullAux = { timestamps: [deadlineToken], contents: [attachment], revocations: [revoked], proofs: [proof], ...states }
  const fullBranch = bundle(proposal, [device1, alice], fullAux)
  const fullMerged = bundle(proposal, [device1, alice, bob].sort((x, y) => id(x) < id(y) ? -1 : 1), fullAux)
  add('merge-all-attachments', { mode: 'merge', bundles: [raw(main), raw(fullBranch), raw(fullBranch)], nowMs: now },
    { valid: true, mergedBundle: pretty(fullMerged), status: 'formed' })

  const left = bundle(proposal, [alice, alice], { contents: [attachment] }), right = bundle(proposal, [bob], { contents: [attachment] })
  const merged = bundle(proposal, [alice, bob].sort((x, y) => id(x) < id(y) ? -1 : 1), { contents: [attachment], timestamps: [], proofs: [], revocations: [] })
  add('merge-independent-branches', { mode: 'merge', bundles: [raw(right), raw(left), raw(right)], nowMs: now },
    { valid: true, mergedBundle: pretty(merged), status: 'formed' })
  add('merge-other-proposal', { mode: 'merge', bundles: [raw(left), raw(bundle(one))], nowMs: now },
    { valid: false, errorCode: 'agreement-id-mismatch' })
  add('merge-invalid-signature', { mode: 'merge', bundles: [raw(left), raw(bundle(proposal, [{ ...bob, signature: alice.signature }]))], nowMs: now },
    { valid: false, errorCode: 'signature-mismatch' })
  assert.equal(new Set(cases.map(c => c.id)).size, cases.length)
  return JSON.stringify({ version: 1, category: 'agreement',
    seedDerivation: 'Ed25519 seed = SHA-256(UTF-8(seedLabel)); test keys only', cases }, null, 2) + '\n'
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const bytes = Buffer.from(generate())
  if (process.argv[2] === '--check') assert.ok(bytes.equals(readFileSync(document)), 'agreement.json differs')
  else writeFileSync(document, bytes)
}
