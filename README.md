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

mistsign is a browser-oriented TypeScript library under development, based on the Go CLI
[tc-sign](https://github.com/tik-choco/tc-sign). It aims to bring electronic signatures for
files and data, signature verification, trust evaluation, and multi-party agreements to any web app.

It accepts [mistseed](https://www.npmjs.com/package/@tik-choco/mistseed)-compatible
DidSigner and DelegationV1 types, implements tc-sign-compatible canonical JSON,
and will assume
[mistlib](https://github.com/tik-choco-lab/mistlib) for requesting and collecting signatures.
The host app will inject its mistlib node; the library will not depend directly on a mistlib node implementation.

## Features

|  |  |
| --- | --- |
| **Signatures** | Sign and verify files and data |
| **Trust** | Evaluate the trust of signatures and signers |
| **Agreements** | Collect signatures and evaluate M-of-N policies |
| **Transport** | Request and collect signatures via mistlib |
| **Portable UI** | Framework-independent Web Components and optional Preact integration |

## Install

The package is not published yet. The planned installation command is:

```sh
npm install @tik-choco/mistsign
```

## Usage

Phase 1 supports tc-sign's `.tcsig` v1 format (`type: tc-sign:signature`).
New formats will use `mistsign:*` type names.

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

`verify` returns a machine-readable `status` (`verified`, `signer-unconfirmed`,
`invalid` or `error`), `exitCode` (0, 2 or 1), and a detailed `result` (or an
error `diagnostic`). Without `expect` or an allowed signers list, an otherwise
valid signature is `signer-unconfirmed`. Allowed signers, delegations and
revocation checks are available via `@tik-choco/mistsign/trust`.

Supported environments are browsers with Web Crypto Ed25519 and Node.js 22+.
RFC 3161 verification is not implemented yet: signing time is self-declared,
`requireTimestamp: true` rejects unconfirmed timestamps, and supplying a token
with TSA trust roots fails closed.

## API

Package entry points (phase 1 implements `.`, `./trust` and `./testing`):

| Subpath | Responsibility |
| --- | --- |
| `.` | Signing and verification |
| `./trust` | Trust evaluation |
| `./agreement` | M-of-N agreements |
| `./transport` | Signature requests and collection |
| `./timestamp` | Timestamp evidence and verification |
| `./elements` | Web Components |
| `./preact` | Optional Preact UI and hooks |
| `./testing` | Test utilities |
| `./ui.css` | UI styles |

## Configuration

The host app will supply the mistlib node. No specific web framework will be required.

## Build from source

```sh
npm ci
npm run typecheck
npm test
npm run build
```

The checked-in common vectors are tested without a tc-sign checkout. To refresh
them from a sibling `../tc-sign` checkout, run `npm run vectors:sync`.

## Status

Under active development. Phase 1 implements detached signatures, verification
and trust evaluation. Timestamp verification, agreements, transport and UI
remain planned.

## License

[Mozilla Public License 2.0](LICENSE)
