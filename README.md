<div align="center">

# mistsign

**Electronic signatures, trust, and multi-party agreements for web apps.**

[![npm](https://img.shields.io/npm/v/@tik-choco/mistsign?logo=npm&logoColor=white&label=npm&color=cb3837)](https://www.npmjs.com/package/@tik-choco/mistsign)
[![release](https://img.shields.io/github/v/release/tik-choco-lab/mistsign?label=release&color=2f6feb)](https://github.com/tik-choco-lab/mistsign/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/tik-choco-lab/mistsign/ci.yml?branch=main&label=CI)](https://github.com/tik-choco-lab/mistsign/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)

English · [日本語](README.ja.md) · [简体中文](README.zh.md)

</div>

---

mistsign is a browser-oriented TypeScript library that shares its signature format with the
[mistsign CLI](https://github.com/tik-choco/tc-sign) (Go, formerly tc-sign). It brings electronic signatures for
files and data, signature verification, trust evaluation, and multi-party agreements to web apps.

It defines `DidSigner` and `DelegationV1` types that are structurally identical to
[mistseed](https://www.npmjs.com/package/@tik-choco/mistseed)'s (mistseed itself is optional) and
supports Ed25519 `did:key` and tc-sign-compatible canonical JSON.

## Features

|  |  |
| --- | --- |
| **Signatures** | Create and verify detached `.tcsig` v1 signatures |
| **Trust** | Evaluate grants, state records, revocations, and allowed signers |
| **Timestamps** | Verify RFC 3161 timestamp tokens |
| **Agreements** | Create proposals, sign decisions, bundle evidence, and evaluate policies such as M-of-N |
| **Transport** | Request and collect signatures via mistlib (planned) |
| **Portable UI** | Framework-independent Web Components and optional Preact integration (planned) |

## Install

The current version is shown on the npm badge above and on [npm](https://www.npmjs.com/package/@tik-choco/mistsign).

```sh
npm install @tik-choco/mistsign
```

Using an AI coding agent? Point it at [llms.txt](llms.txt), or install the [agent skill](skills/README.md). Both also ship in the npm package.

## CLI and MISTL

The same `.tcsig` signatures are made and verified by the `mistsign` CLI, and
[MISTL](https://github.com/tik-choco/mistl) provides the identity: its root DID
gives a mistsign key a `file-sign` grant, so signatures count as that MISTL identity.

```sh
go install github.com/tik-choco/tc-sign/cmd/mistsign@latest
mistsign key generate
mistl key link-mistsign                                  # file-sign grant, 7 days by default
mistsign report.pdf                                      # -> report.pdf.tcsig
mistsign verify --expect <did from mistl key did> report.pdf
```

Roles, the web-app flow, and what stays unchanged for compatibility are in
[docs/INTEGRATION.md](docs/INTEGRATION.md) (Japanese).

## Usage

Detached signatures use tc-sign's `.tcsig` v1 format (`type: tc-sign:signature`).

```ts
import { signFile, verify, type DidSigner } from '@tik-choco/mistsign'

async function signAndVerify(file: File, signer: DidSigner, expectedDid: string) {
  const signature = await signFile(file, signer) // .tcsig bytes
  const outcome = await verify({
    signature,
    content: file,
    options: { expect: expectedDid },
  })
  return { signature, outcome }
}
```

The host supplies the signer (for example, a mistseed DidSigner) and the verifier
obtains `expectedDid` through a separate trusted channel. No private key storage
is handled by mistsign. `signFile` also accepts Blob, Uint8Array and
ReadableStream<Uint8Array> with an explicit `{ name: 'report.pdf' }` option.
File content is hashed incrementally.

A `did:key` whose Ed25519 public key has small order or a non-canonical encoding is
rejected everywhere a DID is read (`invalid-did` for a signer).

`verify` returns a machine-readable `status` (`verified`, `signer-unconfirmed`,
`invalid` or `error`), `exitCode` (0, 2 or 1), and a detailed `result` (or an
error `diagnostic`). Without `expect` or an allowed signers list, an otherwise
valid signature is `signer-unconfirmed`. Allowed signers, grants, state records and
revocation checks are available via `@tik-choco/mistsign/trust`.

Supported environments are browsers with Web Crypto Ed25519 and Node.js 22+.

For RFC 3161 verification, pass a DER-encoded token as `options.timestamp` and trusted
timestamp authority (TSA) root certificates as `options.tsaRoots` to `verify`. Verification
checks the CMS signature, ESS attributes, and the X.509 certificate chain. A verified
`genTime` is used to evaluate grants, revocations, and allowed signers. A token
that fails verification against the supplied roots yields `invalid`. By default,
omitting either the token or the roots leaves the signing time self-declared. Set
`requireTimestamp: true` to require a verified timestamp.

### Signing as another DID

A device key signs as its owner's root DID with a [Grant](https://github.com/tik-choco-lab/protocol)
issued by that root for the purpose `file-sign`:

```ts
const signature = await signFile(file, deviceSigner, { grant })
const outcome = await verify({ signature, content: file, options: { expect: rootDid, states } })
```

- A grant for any other purpose, such as `chat`, yields `invalid` (`invalid-grant`; `result.grant.reason`
  names the failed check). An invalid grant never falls back to the device's own DID.
- `states` takes the root's signed state records, which list revoked devices and grants. Without a
  record from the last 24 hours the signature stays valid but carries the notice
  `revocation-unchecked`; `requireState: true` rejects it instead (`invalid-grant`,
  with `reason` `state-unavailable` or `state-stale`).
- An expired grant still covers signatures dated before its expiry, and that date is the signer's own
  claim. Use `requireTimestamp: true` when a leaked, expired key matters.
- `directOnly: true` accepts only signatures made by the signer's own key (`delegation-not-allowed`).

The older `DelegationV1` does not say what it was issued for, so signatures carrying one are `invalid`
(`legacy-delegation-not-allowed`) and `signFile` no longer creates them. To check a file signed before
grants existed, set `allowLegacyDelegation: true`; the result then carries the notice `legacy-delegation`.

The agreement API creates `mistsign:agreement` v1 proposals, signs accept, reject,
or withdraw decisions, and bundles the decisions and supporting evidence.
`verifyAgreement` checks whether the proposal's formation rules are met. A device decides for a party
only with an `agreement` grant (at most 24 hours) and the party's state record; legacy delegations never
count, and no option allows them. See the [agreement specification](docs/AGREEMENT.md).

## API

Package entry points

| Subpath | Responsibility |
| --- | --- |
| `.` | Signing, verification, Ed25519 `did:key`, and canonical JSON |
| `./trust` | Grants, state records, revocations, allowed signers, and legacy delegations |
| `./agreement` | Proposals, signed decisions, evidence bundles, and formation checks |
| `./transport` | Signature requests and collection (planned, empty entry point) |
| `./timestamp` | RFC 3161 timestamp verification |
| `./elements` | Web Components (planned, empty entry point) |
| `./preact` | Optional Preact UI and hooks (planned, empty entry point) |
| `./testing` | Test utilities |
| `./ui.css` | UI styles (planned, empty stylesheet) |

## Configuration

The core is framework-independent. The planned signature transport will use a
[mistlib](https://github.com/tik-choco-lab/mistlib) node supplied by the host app.

## Build from source

```sh
npm ci
npm run typecheck
npm test
npm run build
npm run test:package  # pack the build and use it as an installed package (offline)
```

The checked-in common vectors are tested without a tc-sign checkout. To refresh
them from a sibling `../tc-sign` checkout, run `npm run vectors:sync`.

### Preparing a release

On `develop`, run `just publish status` to check the current and next versions.
Use `just publish beta` or `just publish stable` to bump the version, run the checks,
and push the release commit to `develop`. Add `--dry-run` to preview the version
and commands. Add `--push` to also run `guru merge main`, or run it later from
`develop`. CI stages the package on npm as `next` for beta or `latest` for stable and creates the `v<version>` tag.
A maintainer approves it under **Staged Packages** on npmjs.com or with `npm stage approve <id>`.

## Status

Under active development. Detached signing and verification, trust evaluation,
RFC 3161 timestamp verification, and agreements are implemented. Transport and
UI are planned.

## License

[Mozilla Public License 2.0](LICENSE)
