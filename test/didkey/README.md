# Weak did:key vectors

`weak-keys.json` lists Ed25519 `did:key` strings that every implementation must
reject when it reads a DID (`expected.valid: false`), plus boundary keys that
must stay accepted (`true`). All are public points; no private keys are involved.

- `order-*`: canonical encodings of the eight points whose order divides 8.
- `*-negative-zero`: x = 0 with the sign bit set.
- `y-p-plus-*`: all 38 encodings with y >= p = 2^255 - 19.
- `smallest-y-*`, `largest-y-*`: valid points next to the rejected range.

The container matches `test/vectors`, but these files are not vendored from
tc-sign, so `npm run vectors:sync` does not touch them. `src/didKey.test.ts` runs them.
Keys that are merely off the curve are not covered: they decode, and every
signature check with them fails.
