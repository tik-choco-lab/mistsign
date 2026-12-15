// mistsign defines DidSigner and DelegationV1 itself so it works without mistseed.
// mistseed is a dev-only dependency here (`import type` only, never loaded at runtime);
// `npm run typecheck` fails when either type drifts from mistseed's, in either direction.
import { describe, expect, it } from 'vitest'
import type { DelegationV1 as MistseedDelegationV1, DidSigner as MistseedDidSigner } from '@tik-choco/mistseed/identity/core'
import type { DelegationV1 } from './trust/delegation.js'
import type { DidSigner } from './wire.js'
import type { DidSigner as RootDidSigner } from './index.js'
import type { DelegationV1 as TrustDelegationV1 } from './trust/index.js'

/** Resolves to `true` only when A and B are assignable to each other and have the same keys. */
type Compatible<A, B> =
  [A] extends [B] ? ([B] extends [A] ? ([keyof A] extends [keyof B] ? ([keyof B] extends [keyof A] ? true : false) : false) : false) : false

// A mismatch turns the right-hand `true` into a type error.
const signerCompatible: Compatible<DidSigner, MistseedDidSigner> = true
const delegationCompatible: Compatible<DelegationV1, MistseedDelegationV1> = true
const rootSignerCompatible: Compatible<RootDidSigner, MistseedDidSigner> = true
const rootDelegationCompatible: Compatible<TrustDelegationV1, MistseedDelegationV1> = true
// An interface would lose the implicit index signature that callers may rely on.
const delegationIndexable: DelegationV1 extends Record<string, string | number> ? true : false = true

// Values cross the boundary in both directions without casts.
const toMistseedSigner = (signer: DidSigner): MistseedDidSigner => signer
const fromMistseedSigner = (signer: MistseedDidSigner): DidSigner => signer
const toMistseedDelegation = (delegation: DelegationV1): MistseedDelegationV1 => delegation
const fromMistseedDelegation = (delegation: MistseedDelegationV1): DelegationV1 => delegation

describe('mistseed type compatibility', () => {
  it('keeps DidSigner and DelegationV1 interchangeable with mistseed types', () => {
    expect([signerCompatible, delegationCompatible, rootSignerCompatible, rootDelegationCompatible,
      delegationIndexable]).toEqual([true, true, true, true, true])
    const signer: DidSigner = { did: 'did:key:z6Mk', sign: async () => new Uint8Array(64) }
    expect(fromMistseedSigner(toMistseedSigner(signer))).toBe(signer)
    const delegation: DelegationV1 = {
      v: 1, root: 'did:key:root', leaf: 'did:key:leaf',
      iat: '2026-01-01T00:00:00.000Z', exp: '2026-02-01T00:00:00.000Z', sig: 'c2ln',
    }
    expect(fromMistseedDelegation(toMistseedDelegation(delegation))).toBe(delegation)
  })
})
