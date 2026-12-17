// Install the packed build from npm the way consumers do, with strict peer resolution: alone, and next
// to each supported mistseed. Needs the network; scripts/check-package.mjs is the offline check.
// Run `npm run build` first.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const run = (cmd, args, cwd) => {
  const out = spawnSync(cmd, args, { cwd, encoding: 'utf8', shell: process.platform === 'win32' && cmd === 'npm' })
  if (out.status !== 0) throw new Error(`${cmd} ${args.join(' ')} failed:\n${out.error ?? ''}${out.stdout}${out.stderr}`)
  return out.stdout
}

const alone = `
import { signFile, verify } from '@tik-choco/mistsign'
import { createTestSignerFromLabel } from '@tik-choco/mistsign/testing'
const content = new TextEncoder().encode('install check\\n')
const signer = await createTestSignerFromLabel('mistsign install check')
const signature = await signFile(content, signer, { name: 'a.txt' })
const outcome = await verify({ signature, content, contentName: 'a.txt', options: { expect: signer.did } })
if (outcome.status !== 'verified') throw new Error('verify returned ' + outcome.status)
`
// Real mistseed keys and delegations go through mistsign without casts.
const withMistseed = `
import { signFile, verify, type DidSigner } from '@tik-choco/mistsign'
import { verifyDelegation, type DelegationV1 } from '@tik-choco/mistsign/trust'
import { createDidIdentity, didSignerFromIdentity, signDelegation } from '@tik-choco/mistseed/identity/core'
const content = new TextEncoder().encode('install check\\n')
const root = await createDidIdentity(), leaf = await createDidIdentity()
const signer: DidSigner = await didSignerFromIdentity(leaf)
const signature = await signFile(content, signer, { name: 'a.txt' })
const outcome = await verify({ signature, content, contentName: 'a.txt', options: { expect: leaf.did } })
if (outcome.status !== 'verified') throw new Error('verify returned ' + outcome.status)
const delegation: DelegationV1 = await signDelegation(root, leaf.did)
if (!await verifyDelegation(delegation, { leaf: leaf.did })) throw new Error('mistseed delegation rejected')
if (await verifyDelegation({ ...delegation, leaf: root.did })) throw new Error('altered delegation accepted')
`

if (!existsSync(join(repo, 'dist/index.js'))) {
  console.error('dist/index.js is missing; run `npm run build` first.')
  process.exit(1)
}
const current = JSON.parse(readFileSync(join(repo, 'package-lock.json'), 'utf8')).packages['node_modules/@tik-choco/mistseed'].version
const work = mkdtempSync(join(tmpdir(), 'mistsign-install-'))
try {
  const [packed] = JSON.parse(run('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', work], repo))
  // 0.2.0 is the lowest mistseed the peer range accepts.
  for (const mistseed of [null, '0.2.0', current]) {
    const name = mistseed ? `with mistseed ${mistseed}` : 'alone', dir = join(work, mistseed ?? 'alone')
    mkdirSync(dir)
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'consumer', private: true, type: 'module' }))
    const specs = [join(work, packed.filename), ...(mistseed ? [`@tik-choco/mistseed@${mistseed}`] : [])]
    run('npm', ['install', '--save-exact', '--strict-peer-deps', '--ignore-scripts', '--no-audit', '--no-fund', ...specs], dir)
    run('npm', ['ls', '--all'], dir)
    const installed = readdirSync(join(dir, 'node_modules')).filter(entry => !entry.startsWith('.'))
      .flatMap(entry => entry.startsWith('@') ? readdirSync(join(dir, 'node_modules', entry)).map(sub => `${entry}/${sub}`) : entry)
    // Optional peers (mistseed, preact, mistlib) must not be pulled in.
    const expected = ['@tik-choco/mistsign', ...(mistseed ? ['@tik-choco/mistseed'] : [])]
    if (installed.sort().join() !== expected.sort().join()) throw new Error(`${name}: installed ${installed.join(', ')}`)
    writeFileSync(join(dir, 'consumer.ts'), mistseed ? withMistseed : alone)
    run(process.execPath, [join(repo, 'node_modules/typescript/bin/tsc'), '--ignoreConfig', '--strict', '--target', 'ES2022',
      '--module', 'NodeNext', '--lib', 'ES2022,DOM', 'consumer.ts'], dir)
    run(process.execPath, ['consumer.js'], dir)
    console.log(`PASS ${name}: ${installed.join(', ')}`)
  }
} catch (error) {
  console.error('FAIL: ' + (error instanceof Error ? error.message : String(error)))
  process.exitCode = 1
} finally {
  rmSync(work, { recursive: true, force: true })
}
