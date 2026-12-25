---
name: mistsign
description: Add electronic signatures, signature verification, trust checks or multi-party agreements to a web app, Node.js program or shell workflow with the mistsign library (@tik-choco/mistsign) or the mistsign CLI. Use when asked to sign or verify files or data with did:key, check .tcsig signatures, evaluate delegations, revocations or allowed signers, verify RFC 3161 timestamps, or collect M-of-N approvals.
---

# mistsign: sign, verify and agree

mistsign makes detached `.tcsig` v1 signatures and `mistsign:agreement` v1 agreements. The
TypeScript library and the Go `mistsign` CLI use the same formats and produce the same verdicts,
so pick by where the code runs, not by features.

## 1. Pick the tool

| Situation | Use |
| --- | --- |
| Browser or Node.js 22+ code | `npm install @tik-choco/mistsign` |
| Shell, CI, or an agent acting without writing code | `go install github.com/tik-choco/tc-sign/cmd/mistsign@latest` (Go 1.26+) |
| A person's long-lived identity (root DID) that issues grants to signing keys | MISTL (`mistl key link-mistsign`, `mistl key delegate --use file-sign`) or mistseed; see [docs/INTEGRATION.md](../../docs/INTEGRATION.md) |

The library never stores private keys. The host passes a `DidSigner`:
`{ did: 'did:key:z6Mk...', sign(bytes): Promise<Uint8Array> }` with Ed25519. mistseed's signer
fits directly (mistseed is optional; mistsign defines the type itself). For tests use
`createTestSignerFromLabel` from `@tik-choco/mistsign/testing`; never ship it.

Check the published version with `npm view @tik-choco/mistsign version`. Use only the entry points
the [README](../../README.md#api) lists as implemented. `./transport`, `./elements`, `./preact` and
`./ui.css` are planned and empty.

## 2. Sign and verify (library)

```ts
import { signFile, verify, type DidSigner } from '@tik-choco/mistsign'

export async function signAndCheck(file: File, signer: DidSigner, expectedDid: string) {
  const signature = await signFile(file, signer)           // .tcsig bytes, store next to the file
  const outcome = await verify({ signature, content: file, options: { expect: expectedDid } })
  if (outcome.status !== 'verified') throw new Error(`signature ${outcome.status}`)
  return signature
}
```

- Inputs other than `File` need a name: `signFile(bytes, signer, { name: 'report.pdf' })`, and the
  verifier passes the same `contentName`.
- A `did:key` with a small-order or non-canonically encoded public key is rejected as `invalid-did`;
  keys from a normal generator are never affected.
- `expectedDid` must reach the verifier through a trusted channel, not from the signature file.
- Treat only `status === 'verified'` as success. `signer-unconfirmed` means the bytes match but no
  `expect` or allowed-signers list confirmed who signed; it still has `exitCode` 0.
- To sign as a person's root DID, pass the grant they issued to your key for `file-sign`:
  `signFile(file, leaf, { grant })`, and verify with `expect` set to the root DID. A grant for another
  purpose, such as `chat`, is `invalid-grant`; ask for the right one, do not work around it.
- Allowed-signers files, revocation documents and timestamps are verifier options:
  `options.signers`, `options.revocations`, `options.timestamp` with `options.tsaRoots`, and
  `options.requireTimestamp`. Helpers are in `@tik-choco/mistsign/trust` and `/timestamp`.
- Pass the root's signed state records as `options.states` so that revoked devices and grants are
  rejected. The notice `revocation-unchecked` means no record from the last 24 hours was supplied;
  `options.requireState: true` rejects such signatures.
- When only the person's own key may sign, set `options.directOnly: true`; any signature with a grant
  or delegation attached is then `invalid`.
- Set `options.allowLegacyDelegation: true` only to check files signed before grants existed, and show
  the user the `legacy-delegation` notice. Never set it to make a new signature pass.

## 3. Agreements (M-of-N approval)

```ts
import { createProposal, signDecision, createBundle, verifyAgreement, agreementId } from '@tik-choco/mistsign/agreement'

const proposal = createProposal({
  purpose: 'org.example:publish', createdAt: new Date().toISOString(), subjects: [],
  parties: [{ did: alice.did, role: 'reviewer' }, { did: bob.did, role: 'reviewer' }],
  terms: { mode: 'inline', mediaType: 'text/plain', text: 'Publish this revision.' },
  formation: { mode: 'roles', required: { reviewer: 2 } }, timePolicy: 'self-declared-ok',
})
const decisions = [await signDecision(proposal, 'accept', alice), await signDecision(proposal, 'accept', bob)]
const result = await verifyAgreement(await createBundle(proposal, decisions), { expectedAgreementId: agreementId(proposal) })
// result.status: 'formed' | 'pending' | 'rejected' | 'expired' | 'invalid' | 'error'
```

Each party signs its own decision with its own signer; exchange the proposal, decisions and bundle
as JSON by any channel. A device decides for a party with
`signDecision(proposal, 'accept', device, { grant, state })`, where `grant` is the party's `agreement`
grant and `state` its current state record, and the bundle carries it:
`createBundle(proposal, decisions, { states: [state] })`. The full rules are in [docs/AGREEMENT.md](../../docs/AGREEMENT.md).

## 4. CLI without a UI

```sh
mistsign key generate                       # see `mistsign --help` for --storage
mistsign key did                            # the signer's DID
mistsign report.pdf                         # -> report.pdf.tcsig
mistsign verify --expect did:key:z6Mk... --json report.pdf
```

Exit code 0: valid (signer confirmed only with `--expect` or `--signers`; check
`identity.checked` in `--json`). 2: not valid or agreement not formed. 1: could not check.
Verification is offline. Agreements: `mistsign request --to <did> file`,
`mistsign accept file.msagreement`, `mistsign bundle ...`, `mistsign verify --json file.msbundle`.

## 5. Check before reporting done

Run a round trip in the target project, for example in a test:

1. Sign sample bytes with `createTestSignerFromLabel('check')` and verify with
   `expect: signer.did`: status must be `verified`.
2. Verify again without `expect`: status must be `signer-unconfirmed`.
3. Change one byte of the content: status must be `invalid`.

Report which of these you ran. Do not claim interoperability with the CLI unless you verified a
library signature with `mistsign verify` (or the reverse).
