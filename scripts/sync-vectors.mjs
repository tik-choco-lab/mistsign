import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const repo = resolve(root, '../tc-sign')
const source = resolve(repo, 'testdata/vectors')
const destination = resolve(root, 'test/vectors')
// Do not refresh the source repository's index or modify its configuration.
const git = (...args) => execFileSync('git', [
  '--no-optional-locks', '-c', `safe.directory=${repo.replaceAll('\\', '/')}`, '-C', repo, ...args,
], { encoding: 'utf8' }).trim()
const commit = git('rev-parse', 'HEAD')
const dirty = git('status', '--porcelain', '--untracked-files=normal') !== ''
const names = (await readdir(source, { withFileTypes: true }))
  .filter(entry => entry.isFile() && entry.name.endsWith('.json')).map(entry => entry.name).sort()
if (names.length === 0) throw new Error('No tc-sign vectors found')
await mkdir(destination, { recursive: true })
const files = {}
for (const name of names) {
  const data = await readFile(resolve(source, name))
  files[name] = createHash('sha256').update(data).digest('hex')
  await writeFile(resolve(destination, name), data)
}
await writeFile(resolve(destination, 'SOURCE.json'), JSON.stringify({
  repository: 'tc-sign', path: 'testdata/vectors', commit, dirty, files,
}, null, 2) + '\n')
console.log(`Synced ${names.length} vectors from ${commit}${dirty ? ' (dirty working tree)' : ''}`)
