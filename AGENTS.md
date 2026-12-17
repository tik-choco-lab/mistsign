# AGENTS.md

Guidance for coding agents working on this repository. To use mistsign in another project, read
[llms.txt](llms.txt) or the [mistsign skill](skills/mistsign/SKILL.md) instead.

## Checks

```sh
npm ci
npm run typecheck
npm test
npm run build
npm run test:package   # after build: installs the packed tarball offline and signs/verifies with it
npm run test:install   # after build: installs it from npm alone and next to mistseed (needs the network)
```

`npm run test:browser` runs the shared suites in Chromium, Firefox and WebKit (needs Playwright browsers).

## Rules

- Formats are shared with the Go `mistsign` CLI ([tik-choco/tc-sign](https://github.com/tik-choco/tc-sign)).
  Keep `tc-sign:signature`, `.tcsig`, `v: 1`, canonical JSON and Ed25519 `did:key` unchanged; see
  [docs/INTEGRATION.md](docs/INTEGRATION.md#互換のために変えないもの). The common vectors under
  `test/vectors` must keep passing; refresh them only with `npm run vectors:sync`.
- Agreement changes follow [docs/AGREEMENT.md](docs/AGREEMENT.md) and its vectors in `test/agreement`.
- Never store or log private keys; the library takes a host-supplied `DidSigner`.
- When you change a public API, entry point or behavior, update README.md, README.ja.md, README.zh.md,
  llms.txt and skills/mistsign/SKILL.md together. `test/agent-docs.test.mjs` fails if the agent docs
  name an export or entry point that does not exist, link a missing file, or pin a version other than
  package.json.
- Releases use `just publish` (see README, "Preparing a release"); do not edit the version by hand.
