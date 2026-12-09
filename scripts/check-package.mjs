// Check the npm package as consumers get it, offline: pack the current build,
// install the tarball into a scratch project, type-check and import every export,
// and sign and verify a file through the packaged code. Run `npm run build` first.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const failures = []
const fail = message => failures.push(message)
const run = (cmd, args, cwd) => {
  const out = spawnSync(cmd, args, { cwd, encoding: 'utf8', shell: process.platform === 'win32' })
  if (out.status !== 0) throw new Error(`${cmd} ${args.join(' ')} failed:\n${out.stdout}${out.stderr}`)
  return out.stdout
}

if (!existsSync(join(repo, 'dist/index.js'))) {
  console.error('dist/index.js is missing; run `npm run build` first.')
  process.exit(1)
}

const work = mkdtempSync(join(tmpdir(), 'mistsign-package-'))
try {
  const [packed] = JSON.parse(run('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', work], repo))
  const pkgDir = join(work, 'node_modules/@tik-choco/mistsign')
  mkdirSync(pkgDir, { recursive: true })
  run('tar', ['-xzf', join(work, packed.filename), '-C', pkgDir, '--strip-components=1'])
  // Peer and type dependencies come from this checkout; the check needs no network.
  for (const dep of ['preact', '@tik-choco/mistseed', '@tik-choco/mistlib-web']) {
    if (!existsSync(join(repo, 'node_modules', dep))) continue
    mkdirSync(dirname(join(work, 'node_modules', dep)), { recursive: true })
    symlinkSync(join(repo, 'node_modules', dep), join(work, 'node_modules', dep), 'junction')
  }

  const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'))
  const files = packed.files.map(file => file.path)
  for (const required of ['README.md', 'LICENSE', 'package.json']) if (!files.includes(required)) fail(`missing ${required}`)
  for (const file of files) {
    if (/\.test\.|(^|\/)src\/|\.tsbuildinfo$/.test(file)) fail(`ships a development file: ${file}`)
  }
  const subpaths = Object.keys(pkg.exports)
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    for (const file of typeof target === 'string' ? [target] : Object.values(target)) {
      if (!existsSync(join(pkgDir, file))) fail(`exports["${subpath}"] points to missing ${file}`)
    }
  }

  const modules = subpaths.filter(subpath => subpath.endsWith('.css') === false)
    .map(subpath => '@tik-choco/mistsign' + subpath.slice(1))
  const consumer = `
import { signFile, verify } from '@tik-choco/mistsign'
import { createTestSignerFromLabel } from '@tik-choco/mistsign/testing'
${modules.map((name, i) => `import * as m${i} from '${name}'`).join('\n')}
export const loaded: object[] = [${modules.map((_, i) => `m${i}`).join(', ')}]
const bytes = new TextEncoder().encode('package check\\n')
const signer = await createTestSignerFromLabel('mistsign package check')
const signature = await signFile(bytes, signer, { name: 'a.txt' })
const outcome = await verify({ signature, content: bytes, contentName: 'a.txt', options: { expect: signer.did } })
if (outcome.status !== 'verified') throw new Error('packaged verify returned ' + outcome.status)
console.log('imported ' + loaded.length + ' exports; signed and verified with the packaged build')
`
  writeFileSync(join(work, 'package.json'), JSON.stringify({ type: 'module', private: true }))
  writeFileSync(join(work, 'consumer.ts'), consumer)
  writeFileSync(join(work, 'tsconfig.json'), JSON.stringify({
    compilerOptions: {
      target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext', strict: true,
      noEmit: true, skipLibCheck: false, lib: ['ES2022', 'DOM'], types: [],
    },
    files: ['consumer.ts'],
  }))
  const tsc = spawnSync(process.execPath, [join(repo, 'node_modules/typescript/bin/tsc'), '-p', work], { cwd: work, encoding: 'utf8' })
  if (tsc.status !== 0) fail(`consumer type check failed:\n${tsc.stdout}${tsc.stderr}`)
  writeFileSync(join(work, 'consumer.mjs'), consumer.replace('export const loaded: object[]', 'export const loaded'))
  const node = spawnSync(process.execPath, ['consumer.mjs'], { cwd: work, encoding: 'utf8' })
  if (node.status !== 0) fail(`consumer run failed:\n${node.stdout}${node.stderr}`)
  else process.stdout.write(node.stdout)

  console.log(`${pkg.name}@${pkg.version}: ${files.length} files, ${(packed.unpackedSize / 1024).toFixed(0)} KiB unpacked`)
} catch (error) {
  fail(error instanceof Error ? error.message : String(error))
} finally {
  rmSync(work, { recursive: true, force: true })
}

if (failures.length) {
  for (const message of failures) console.error('FAIL: ' + message)
  process.exit(1)
}
console.log('package check passed')
