import { hex, sha256, utf8 } from '../bytes.js'
import { isEd25519DidKey } from '../didKey.js'
import { MistsignError } from '../errors.js'
import { canonicalJson } from '../json.js'
import type { JsonInput } from '../json.js'
import { ascending, hasFields, isHex, isMillis, isSignature, need, readRecord, Rejection, verifyRecord } from './record.js'

/** A root's signed list of devices and revocations (protocol docs/plans/auth/state.md). */
export type StateV1 = {
  t: 'mist-state'
  v: 1
  root: string
  /** Increases by one per record. Two different records with one number are a conflict. */
  seq: number
  /** Unix epoch milliseconds, claimed by the root. */
  ts: number
  prev: string | null
  /** SHA-256 of the next root DID, committed in advance. */
  next: string | null
  pred: { root: string; at: number } | null
  devices: { did: string; kind: 'browser' | 'native'; added: number }[]
  revoked: { devices: { did: string; at: number }[]; grants: { id: string; at: number }[] }
  sig: string
}

export const STATE_LIMIT = 48 << 10
const SKEW = 300_000
export const DAY = 86_400_000
const REVOCATION_CAP = 1024

function readState(input: unknown): StateV1 {
  const r = readRecord(input, STATE_LIMIT)
  need(hasFields(r, 't v root seq ts prev next pred devices revoked sig'), 'schema')
  const { root, seq, ts, prev, next, pred, devices, revoked } = r
  need(r.t === 'mist-state' && r.v === 1 && isEd25519DidKey(root) && isMillis(seq) && seq > 0 && isMillis(ts) &&
    (seq === 1 ? prev === null : isHex(prev, 64)) && (next === null || isHex(next, 64)) && isSignature(r.sig) &&
    (pred === null || hasFields(pred, 'root at') && isEd25519DidKey(pred.root) && pred.root !== root && isMillis(pred.at)), 'schema')
  const time = (at: unknown) => isMillis(at) && at - ts <= SKEW
  const device = (did: unknown) => did !== root && isEd25519DidKey(did)
  const list = (value: unknown, cap: number, fields: string, key: string, valid: (item: Record<string, unknown>) => boolean) =>
    Array.isArray(value) && value.length <= cap && value.every(item => hasFields(item, fields) && valid(item)) &&
    ascending(value, item => item[key])
  need(list(devices, 64, 'did kind added', 'did', d => device(d.did) && (d.kind === 'browser' || d.kind === 'native') && time(d.added)), 'schema')
  need(hasFields(revoked, 'devices grants') &&
    list(revoked.devices, 256, 'did at', 'did', d => device(d.did) && time(d.at)) &&
    list(revoked.grants, 128, 'id at', 'id', g => isHex(g.id, 32) && time(g.at)), 'schema')
  const state = r as unknown as StateV1
  const active = new Set(state.devices.map(d => d.did))
  need(!state.revoked.devices.some(d => active.has(d.did)), 'schema')
  return state
}

/** Check the form and the root's signature. */
export async function readSignedState(input: unknown): Promise<StateV1> {
  const state = readState(input)
  need(await verifyRecord('mist-state/v1', state.root, state), 'signature')
  return state
}

/** Parse a state record and verify its root's signature. Throws `invalid-state`. */
export async function parseState(input: JsonInput | StateV1): Promise<StateV1> {
  try { return await readSignedState(input) } catch (cause) { throw new MistsignError('invalid-state', { cause }) }
}

/** SHA-256 (lowercase hex) of the canonical record including `sig`. Agreement decisions sign this value. */
export async function stateDigest(state: StateV1): Promise<string> {
  return hex(await sha256(utf8.encode(canonicalJson(state))))
}

interface Entry { state: StateV1; digest: string }
export interface RootState {
  entries: Map<number, Entry>
  /** The first two records seen that contradict each other. */
  conflict?: [Entry, Entry]
  next: Set<string>
  pred: Map<string, number>
  devices: Map<string, number>
  grants: Map<string, number>
  /** More revocations than can be tracked: nothing this root issued is trusted. */
  overflow: boolean
}

function keepEarliest(map: Map<string, number>, id: string, at: number) {
  map.set(id, Math.min(map.get(id) ?? Infinity, at))
}
function contradicts(a: Entry, b: Entry): boolean {
  const [low, high] = a.state.seq <= b.state.seq ? [a, b] : [b, a]
  const old = low.state, late = high.state
  return old.seq === late.seq || late.seq === old.seq + 1 && late.prev !== low.digest ||
    old.next !== null && old.next !== late.next ||
    old.pred?.root !== late.pred?.root || old.pred?.at !== late.pred?.at
}

/**
 * State records supplied for one verification. Unlike a long-running peer's store it keeps every
 * record, because the caller bounds the input and an old agreement needs the record of its time.
 */
export class StateStore {
  private readonly roots = new Map<string, RootState>()
  private readonly didHashes = new Map<string, string>()

  get(root: string): RootState | undefined { return this.roots.get(root) }

  /** Add a record whose signature was checked. Revocations count even in an old or conflicting record. */
  async add(state: StateV1, nowMs: number): Promise<'duplicate' | 'conflict' | 'updated' | 'stale'> {
    need(state.ts - nowMs <= SKEW, 'future-ts')
    const entry = { state, digest: await stateDigest(state) }
    if (!this.didHashes.has(state.root)) this.didHashes.set(state.root, hex(await sha256(utf8.encode(state.root))))
    let root = this.roots.get(state.root)
    if (!root) {
      root = { entries: new Map(), next: new Set(), pred: new Map(), devices: new Map(), grants: new Map(), overflow: false }
      this.roots.set(state.root, root)
    }
    if (this.has(state.root, entry.digest)) return 'duplicate'
    for (const { did, at } of state.revoked.devices) keepEarliest(root.devices, did, at)
    for (const { id, at } of state.revoked.grants) keepEarliest(root.grants, id, at)
    root.overflow ||= root.devices.size > REVOCATION_CAP || root.grants.size > REVOCATION_CAP
    if (state.next !== null) root.next.add(state.next)
    if (state.pred) keepEarliest(root.pred, state.pred.root, state.pred.at)
    const other = [...root.entries.values()].find(e => contradicts(e, entry))
    if (other) {
      root.conflict ??= [other, entry]
      return 'conflict'
    }
    const latest = Math.max(0, ...root.entries.keys())
    root.entries.set(state.seq, entry)
    return state.seq > latest ? 'updated' : 'stale'
  }

  has(root: string, digest: string): boolean {
    const known = this.roots.get(root)
    return !!known && [...known.entries.values(), ...known.conflict ?? []].some(e => e.digest === digest)
  }

  /** The highest-numbered record that existed at `at`. */
  recordAt(root: string, at: number): StateV1 | undefined {
    let found: StateV1 | undefined
    for (const { state } of this.roots.get(root)?.entries.values() ?? []) {
      if (state.ts - at <= SKEW && (!found || state.seq > found.seq)) found = state
    }
    return found
  }

  /** When a committed successor says to stop trusting this root. */
  retiredAt(root: string): number | undefined {
    const next = this.roots.get(root)?.next
    let first: number | undefined
    if (next?.size) for (const [did, candidate] of this.roots) {
      const at = candidate.pred.get(root)
      if (at !== undefined && next.has(this.didHashes.get(did)!)) first = Math.min(first ?? Infinity, at)
    }
    return first
  }

  /** Check the record whose digest a document signed: it must itself have been usable at `at` and list the device. */
  checkSigned(root: string, digest: string, device: string, at: number): void {
    const record = [...this.roots.get(root)?.entries.values() ?? []].find(e => e.digest === digest)?.state
    need(record && record.ts - at <= SKEW, 'state-unavailable')
    need(record.ts >= at - DAY, 'state-stale')
    need(record.devices.some(d => d.did === device), 'device-unlisted')
  }

  /** Why a signature without a Grant must not count: made by `root` itself, or by the `device` of a legacy delegation. */
  stopped(root: string, at: number, timeProven: boolean, device?: string): 'revoked' | 'root-retired' | 'state-conflict' | undefined {
    const known = this.roots.get(root)
    const applies = (time: number | undefined) => time !== undefined && !(timeProven && at < time)
    if (device !== undefined && known && (known.overflow || applies(known.devices.get(device)))) return 'revoked'
    if (applies(this.retiredAt(root))) return 'root-retired'
    if (known?.conflict) return 'state-conflict'
  }
}

/** Load the verifier's own records; a bad one is an input error, as with revocation documents. */
export async function loadStates(inputs: readonly (JsonInput | StateV1)[], nowMs: number, store = new StateStore()): Promise<StateStore> {
  try { for (const input of inputs) await store.add(await readSignedState(input), nowMs) } catch (cause) {
    if (cause instanceof Rejection) throw new MistsignError('invalid-state', { cause })
    throw cause
  }
  return store
}
