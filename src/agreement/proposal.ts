import { hex, utf8 } from '../bytes.js'
import type { JsonObject } from '../json.js'
import { AgreementError, check } from './errors.js'
import { array, base64, contentId, did, digest, digestHex, extensions, fields, header, id, label,
  mediaType, namespaced, object, timestamp } from './schema.js'
import { PROPOSAL_LIMIT, readDocument } from './strict.js'
import { PROPOSAL } from './types.js'
import type { Proposal, ProposalFields, ProposalInput } from './types.js'

function validateSubjects(p: JsonObject): Set<string> {
  const ids = new Set<string>()
  array(p.subjects, 256)
  for (const s of p.subjects) {
    fields(s, 'id sha256 size mediaType', 'name inlineBase64')
    check(label(s.id) && digestHex(s.sha256) && typeof s.size === 'number' && s.size >= 0 && mediaType(s.mediaType))
    check(!ids.has(s.id), 'duplicate-subject')
    ids.add(s.id)
    if ('name' in s) {
      check(typeof s.name === 'string' && !/[\p{Cc}/\\]/u.test(s.name))
      check(utf8.encode(s.name).length <= 255, 'resource-limit')
    }
    if ('inlineBase64' in s) {
      const bytes = base64(s.inlineBase64)
      check(bytes.length === s.size && digest(bytes) === s.sha256, 'content-mismatch')
    }
  }
  return ids
}

function validateParties(p: JsonObject) {
  array(p.parties, 256)
  check(p.parties.length >= 2)
  const parties = new Set<string>()
  const roles = new Map<string, number>()
  for (const party of p.parties) {
    fields(party, 'did role', 'displayName')
    did(party.did)
    check(!parties.has(party.did), 'duplicate-party')
    parties.add(party.did)
    check(label(party.role))
    roles.set(party.role, (roles.get(party.role) ?? 0) + 1)
    if ('displayName' in party) {
      check(typeof party.displayName === 'string' && party.displayName.length > 0 && !/\p{Cc}/u.test(party.displayName))
      check([...party.displayName].length <= 200, 'resource-limit')
    }
  }
  if ('proposer' in p) { did(p.proposer); check(parties.has(p.proposer), 'party-unlisted') }
  const f = p.formation
  object(f)
  switch (f.mode) {
    case 'all': fields(f, 'mode'); break
    case 'threshold':
      fields(f, 'mode minAccept')
      check(typeof f.minAccept === 'number' && f.minAccept >= 1 && f.minAccept <= parties.size, 'invalid-formation')
      break
    case 'roles':
      fields(f, 'mode required')
      object(f.required)
      check(Object.keys(f.required).length > 0, 'invalid-formation')
      for (const [role, n] of Object.entries(f.required)) {
        check(typeof n === 'number' && n >= 1 && n <= (roles.get(role) ?? 0), 'invalid-formation')
      }
      break
    default: check(false, 'invalid-formation')
  }
}

export function parseProposal(input: ProposalInput): Proposal {
  const p = readDocument(input, PROPOSAL_LIMIT)
  header(p, PROPOSAL)
  fields(p, 'type v nonce purpose createdAt subjects terms parties formation timePolicy',
    'expiresAt proposer supersedes extensions criticalExtensions')
  check(typeof p.nonce === 'string' && /^[0-9a-f]{32}$/.test(p.nonce) && namespaced(p.purpose))
  const created = timestamp(p.createdAt)
  if ('expiresAt' in p) check(timestamp(p.expiresAt) > created, 'invalid-time')
  check(p.timePolicy === 'self-declared-ok' || p.timePolicy === 'timestamp-required')
  const ids = validateSubjects(p)
  const t = p.terms
  object(t)
  if (t.mode === 'inline') {
    fields(t, 'mode mediaType text')
    check((t.mediaType === 'text/plain' || t.mediaType === 'text/markdown') && typeof t.text === 'string' && t.text.length > 0)
    check(utf8.encode(t.text).length <= 256 * 1024, 'resource-limit')
  } else {
    fields(t, 'mode subjectId')
    check(t.mode === 'subject')
    check(label(t.subjectId) && ids.has(t.subjectId), 'invalid-reference')
  }
  validateParties(p)
  extensions(p)
  if ('supersedes' in p) check(id(p.supersedes) && p.supersedes !== contentId(p), 'invalid-reference')
  return p as unknown as Proposal
}

export function createProposal(fields: ProposalFields): Proposal {
  const data = readDocument(fields, PROPOSAL_LIMIT)
  check(!('nonce' in data || 'type' in data || 'v' in data))
  let nonce: string
  try { nonce = hex(globalThis.crypto.getRandomValues(new Uint8Array(16))) } catch { throw new AgreementError('crypto-error') }
  return parseProposal({ ...data, type: PROPOSAL, v: 1, nonce } as Proposal)
}
export function agreementId(proposal: ProposalInput): string { return contentId(parseProposal(proposal)) }
