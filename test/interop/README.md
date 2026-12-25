# Interop test data

`interop.json` holds real artifacts made on 2026-12-09 by three implementations of
the `.tcsig` v1 format: MISTL (`mistl key delegate`, `mistl key link-mistsign`,
`mistl sign`), the mistsign CLI, and this library.

All keys are throwaway **test keys**. Each Ed25519 seed is SHA-256 of the public
label in `keys.*.seedLabel`, the same rule as `createTestSignerFromLabel`, so
anyone can recreate them. The signatures and delegations are public data and
are not secrets. Never use these keys for anything else.

The signatures carry the legacy `DelegationV1`, so they verify only with
`allowLegacyDelegation`. Signatures with grants are in `test/auth/file-sign.json`.

The delegations are valid until 2027-02-07. `src/interop.test.ts` pins `now`, so
the tests keep passing after that.

`mistlRevoke` holds real output of `mistl key revoke` (MISTL develop with the
in-progress command, run in an isolated `--state-dir`): two cumulative
`tc-sign:revocation` documents signed by that instance's root, and a signature
by the mistsign CLI leaf it revoked (`mistl key link-mistsign` + `mistsign sign`).
The same files are in tik-choco/tc-sign `testdata/mistl-interop`. That root key
was made by a throwaway instance, never exported, and not kept; no seed label
exists for it, so only verification is tested.
