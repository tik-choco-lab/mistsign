// The protocol's own Grant and state record vectors (test/auth/README.md).
import { describe, expect, it } from 'vitest'
import grants from '../test/auth/auth-grant-v1.json' with { type: 'json' }
import states from '../test/auth/auth-state-v1.json' with { type: 'json' }
import { checkGrant } from './trust/grant.js'
import type { GrantRequest } from './trust/grant.js'
import { Rejection } from './trust/record.js'
import { loadStates, readSignedState, StateStore } from './trust/state.js'

const outcome = async (run: () => Promise<object>) => {
  try { return { accepted: true, ...await run() } } catch (err) {
    if (err instanceof Rejection) return { accepted: false, reason: err.reason }
    throw err
  }
}
// The shared strict reader names a few JSON errors differently.
const reason = (name: string) => ({ syntax: 'invalid-json', number: 'invalid-number' })[name] ?? name

describe('protocol grant vectors', () => {
  it('has every case', () => expect(grants.cases).toHaveLength(96))
  it.each(grants.cases.map(c => [c.id, c] as const))('%s', async (_id, { input, context, expected }) => {
    const { now, states: records, ...request } = context
    const actual = await outcome(async () => ({ identity: await checkGrant(input, request as GrantRequest, await loadStates(records, now)) }))
    expect(actual).toEqual('reason' in expected ? { ...expected, reason: reason(expected.reason!) } : expected)
  })
})

describe('protocol state vectors', () => {
  type Merge = { knownRoots: string[]; now: number; records: string[] }
  // mistsign takes any signed record that the verifier or a bundle supplies, so it has no list of known roots.
  const cases = (states.cases as unknown as { id: string; kind: string; input: Merge; expected: Record<string, unknown> }[])
    .filter(c => c.kind === 'merge' && !['unknown-root', 'succession'].includes(c.expected.reason as string))
  it('has merge cases', () => expect(cases.length).toBeGreaterThan(20))
  it.each(cases.map(c => [c.id, c] as const))('%s', async (_id, { input, expected }) => {
    const store = new StateStore()
    const seen = new Set<string>()
    const outcomes: string[] = []
    const actual = await outcome(async () => {
      for (const text of input.records) {
        const state = await readSignedState(text)
        outcomes.push(await store.add(state, input.now))
        seen.add(state.root)
      }
      return {}
    })
    if (expected.accepted === false) {
      expect(actual).toEqual({ accepted: false, reason: reason(expected.reason as string) })
      expect(outcomes).toHaveLength(expected.index as number)
      return
    }
    expect(outcomes).toEqual((expected.outcomes as { outcome: string }[]).map(o => o.outcome))
    const sorted = (map: Map<string, number>, key: string) => [...map].sort(([a], [b]) => a < b ? -1 : 1).map(([id, at]) => ({ [key]: id, at }))
    const actualStores = Object.fromEntries([...seen].map(did => {
      const root = store.get(did)!
      const latestSeq = Math.max(...root.entries.keys())
      return [did, { latestSeq, latestDigest: root.entries.get(latestSeq)!.digest, conflict: !!root.conflict,
        retiredAt: store.retiredAt(did) ?? null, revokedDevices: sorted(root.devices, 'did'), revokedGrants: sorted(root.grants, 'id') }]
    }))
    const wanted = Object.fromEntries(Object.entries(expected.stores as Record<string, { successors: unknown }>)
      .map(([did, { successors: _, ...rest }]) => [did, rest]))
    expect(actualStores).toEqual(wanted)
  })
})
