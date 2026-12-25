/// <reference types="node" />
// Optional round trip with installed CLIs. Skipped unless MISTSIGN_CLI and/or
// MISTL_CLI point to a mistsign or mistl executable, for example:
//   MISTSIGN_CLI=$(command -v mistsign) MISTL_CLI=$(command -v mistl) npx vitest run src/interop-cli.test.ts
// Only offline `verify` commands are run; no key store or daemon is touched.
// `mistl verify` runs mistsign, so it needs mistsign on PATH or MISTL_MISTSIGN.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { signFile } from './index.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { testRevocation } from './interop.fixture.js'
import data from '../test/interop/interop.json' with { type: 'json' }

const ROOT = data.keys.mistlRoot.did
const clis = [
  ['mistsign', process.env.MISTSIGN_CLI],
  ['mistl', process.env.MISTL_CLI],
].filter((entry): entry is [string, string] => !!entry[1])

const dir = mkdtempSync(join(tmpdir(), 'mistsign-interop-'))
afterAll(() => rmSync(dir, { recursive: true, force: true }))
const file = (name: string, body: string) => { const path = join(dir, name); writeFileSync(path, body); return path }
const original = file(data.content.name, data.content.text)
const altered = file('altered.txt', 'hello interoP\n')

const LEGACY = '--allow-legacy-delegation'
const run = (cli: string, sig: string, target: string, expectDid: string, ...extra: string[]) =>
  spawnSync(cli, ['verify', '--sig', sig, '--expect', expectDid, ...extra, target], { encoding: 'utf8' }).status

if (clis.length === 0) it.skip('set MISTSIGN_CLI or MISTL_CLI to run the CLI round trip', () => {})

describe.each(clis)('%s CLI verify', (name, cli) => {
  // mistl 0.4.0-beta.1 and older have no `verify`; report that instead of exit-code mismatches.
  it('provides the verify command', () => {
    const help = spawnSync(cli, ['verify', '--help'], { encoding: 'utf8' })
    expect(help.status, `${cli} has no \`verify\` command. ` + (name === 'mistl'
      ? 'Use a mistl build with `mistl verify` and `mistl key link-mistsign`, and set MISTL_MISTSIGN if mistsign is not on PATH.'
      : 'Point MISTSIGN_CLI at the mistsign CLI from tik-choco/tc-sign.')).toBe(0)
  })

  // The recorded signatures carry the legacy DelegationV1; a CLI without this flag predates grants.
  it.each(Object.entries(data.signatures))('accepts %s as the MISTL root only on request and rejects altered content', (id, sig) => {
    const path = file(`${name}-${id}.tcsig`, sig.tcsig)
    expect(run(cli, path, original, ROOT)).toBe(2)
    expect(run(cli, path, original, ROOT, LEGACY)).toBe(0)
    expect(run(cli, path, altered, ROOT, LEGACY)).toBe(2)
  })

  it('rejects a leaf revoked by the MISTL root and ignores other issuers', async () => {
    const sig = file(`${name}-revoked.tcsig`, data.signatures.cliDelegated.tcsig)
    const byRoot = file(`${name}-root-revocation.json`, (await testRevocation(data.keys.mistlRoot.seedLabel, data.keys.cliLeaf.did)).text)
    const byOther = file(`${name}-other-revocation.json`, (await testRevocation('mistsign interop unrelated issuer', data.keys.cliLeaf.did)).text)
    expect(run(cli, sig, original, ROOT, LEGACY, '--revocations', byRoot)).toBe(2)
    expect(run(cli, sig, original, ROOT, LEGACY, '--revocations', byOther)).toBe(0)
  })

  it('rejects the leaf revoked by a real `mistl key revoke` document', () => {
    const real = data.mistlRevoke
    const target = file(`${name}-${real.content.name}`, real.content.text)
    const sig = file(`${name}-${real.content.name}.tcsig`, real.tcsig)
    const revocations = file(`${name}-mistl-revocations.json`, real.revocations.cumulative.text)
    expect(run(cli, sig, target, real.root, LEGACY)).toBe(0)
    expect(run(cli, sig, target, real.root, LEGACY, '--revocations', revocations)).toBe(2)
  })

  it('accepts a signature made now by this library', async () => {
    const signer = await createTestSignerFromLabel('mistsign interop cli')
    const path = join(dir, `fresh-${name}.tcsig`)
    writeFileSync(path, await signFile(new TextEncoder().encode(data.content.text), signer, { name: data.content.name }))
    expect(run(cli, path, original, signer.did)).toBe(0)
    expect(run(cli, path, original, ROOT)).toBe(2)
  })
})
