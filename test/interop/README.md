# Interop test data

`interop.json` holds real artifacts made on 2026-12-09 by three implementations of
the `.tcsig` v1 format: MISTL (`mistl key delegate`, `mistl key link-mistsign`,
`mistl sign`), the mistsign CLI, and this library.

All keys are throwaway **test keys**. Each Ed25519 seed is SHA-256 of the public
label in `keys.*.seedLabel`, the same rule as `createTestSignerFromLabel`, so
anyone can recreate them. The signatures and delegations are public data and
are not secrets. Never use these keys for anything else.

The delegations are valid until 2027-02-07. `src/interop.test.ts` pins `now`, so
the tests keep passing after that.
