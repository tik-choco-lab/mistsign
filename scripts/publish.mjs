import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const packageName = '@tik-choco/mistsign'
const manifests = ['package.json', 'package-lock.json']
const bumps = ['minor', 'patch', 'major']
const flags = ['--push', '--allow-changes', '--dry-run']
const usage = `Usage: just publish [command]
  status (default)
  beta [minor|patch|major] [--push] [--allow-changes] [--dry-run]
  stable [patch|minor|major] [--push] [--allow-changes] [--dry-run]
  help | -h | --help

Run releases on develop. The default bump is minor for beta and patch for stable.
An existing beta is incremented or promoted regardless of the bump argument.
Both release commands push the release commit to develop. With --push, guru also
merges it into main and pushes main to trigger npm staging in CI.
--allow-changes permits unrelated unstaged changes with clean package files.
--dry-run previews the version and commands offline.`

function parseVersion(version) {
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-beta\.(0|[1-9]\d*))?$/.exec(version)
  if (!match || match[0] !== version) return null
  const base = match.slice(1, 4).map(Number)
  if (!base.every(Number.isSafeInteger)) return null
  return { base, beta: match[4] === undefined ? null : BigInt(match[4]) }
}

export function nextVersion(version, command, bump) {
  const parsed = parseVersion(version)
  if (!parsed) throw new Error(`unsupported version: ${version}`)
  if (command !== 'beta' && command !== 'stable') throw new Error(`unknown release command: ${command}`)
  if (bump !== undefined && !bumps.includes(bump)) throw new Error(`unknown bump: ${bump}`)

  const { base, beta } = parsed
  if (beta !== null) {
    if (command === 'beta') return `${base.join('.')}-beta.${beta + 1n}`
    if (base.join('.') === '0.0.0') throw new Error('0.0.0 is a development placeholder')
    return base.join('.')
  }

  const index = ['major', 'minor', 'patch'].indexOf(bump ?? (command === 'beta' ? 'minor' : 'patch'))
  const target = base.map((part, i) => i < index ? part : i === index ? part + 1 : 0)
  if (!target.every(Number.isSafeInteger)) throw new Error(`version bump exceeds npm's numeric range: ${version}`)
  return `${target.join('.')}${command === 'beta' ? '-beta.1' : ''}`
}

function commandText(command, args) {
  return [command, ...args.map(arg => /\s/.test(arg) ? JSON.stringify(arg) : arg)].join(' ')
}

function run(command, args, options = {}) {
  const settings = { cwd: root, encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], ...options }
  if (process.platform === 'win32' && command === 'npm') {
    // npm is a .cmd shim on Windows. Every npm argument here is a fixed token or a validated version.
    return spawnSync(['npm.cmd', ...args].join(' '), { ...settings, shell: true })
  }
  return spawnSync(command, args, settings)
}

function failure(command, args, result) {
  const detail = result.error?.message || result.stderr?.trim().split(/\r?\n/)[0] || result.signal || `exit ${result.status}`
  return new Error(`${commandText(command, args)} failed (${detail})`)
}

function git(...args) {
  const result = run('git', ['--no-optional-locks', ...args])
  if (result.status !== 0) throw failure('git', args, result)
  return result.stdout.trimEnd()
}

function originRefs() {
  const args = ['ls-remote', 'origin', 'refs/heads/develop', 'refs/heads/main', 'refs/tags/v*']
  const result = run('git', args, { timeout: 15000 })
  if (result.status !== 0) throw failure('git', args, result)
  return new Map(result.stdout.trim().split(/\r?\n/).filter(Boolean).map(line => {
    const [hash, ref] = line.split('\t')
    return [ref, hash]
  }))
}

function npmView(spec, field) {
  const args = ['view', spec, field, '--json', '--prefer-online', '--fetch-retries=0', '--fetch-timeout=10000']
  const result = run('npm', args, { timeout: 15000 })
  if (result.status === 0) return JSON.parse(result.stdout)
  // npm emits E404 for an unpublished package or an exact version that does not exist.
  let code
  try { code = JSON.parse(result.stdout)?.error?.code } catch {}
  if (code === 'E404') return null
  if (code) throw new Error(`npm view ${spec} ${field} failed (${code})`)
  throw failure('npm', args, result)
}

function latestTag(tags) {
  const versions = tags.map(tag => ({ tag, version: parseVersion(tag.slice(1)) }))
    .filter(({ version }) => version)
  versions.sort((a, b) => {
    for (const [i, part] of a.version.base.entries()) {
      if (part !== b.version.base[i]) return part < b.version.base[i] ? -1 : 1
    }
    const left = a.version.beta
    const right = b.version.beta
    if (left === right) return 0
    return right === null || (left !== null && left < right) ? -1 : 1
  })
  return versions.at(-1)?.tag ?? 'none'
}

function showStatus(version) {
  const line = (label, value) => console.log(`${label.padEnd(26)}${value}`)
  const optional = (label, read) => {
    try { line(label, read()) }
    catch (error) { line(label, `unavailable (${error.message})`) }
  }
  const difference = (main, develop) => {
    const [mainOnly, developOnly] = git('rev-list', '--left-right', '--count', `${main}...${develop}`).split(/\s+/)
    return `${developOnly} develop-only, ${mainOnly} main-only commits`
  }

  line('branch', `${git('branch', '--show-current') || '(detached HEAD)'} @ ${git('rev-parse', '--short', 'HEAD')}`)
  line('working tree', git('status', '--porcelain') ? 'dirty' : 'clean')
  line('package.json', version)
  optional('npm dist-tags', () => {
    const tags = npmView(packageName, 'dist-tags')
    if (tags === null) return 'unpublished'
    return Object.entries(tags).map(([tag, value]) => `${tag}=${value}`).join(', ') || 'none'
  })
  line('latest local tag', latestTag(git('tag', '--list', 'v*').split(/\r?\n/).filter(Boolean)))
  let remote
  optional('latest origin tag', () => {
    remote = originRefs()
    return latestTag([...remote.keys()].filter(ref => ref.startsWith('refs/tags/v')).map(ref => ref.slice('refs/tags/'.length)))
  })
  optional('develop vs main (local)', () => difference('refs/heads/main', 'refs/heads/develop'))
  const main = remote?.get('refs/heads/main')
  const develop = remote?.get('refs/heads/develop')
  if (main && develop) {
    optional('develop vs main (origin)', () => difference(main, develop))
    line('origin/develop vs HEAD', develop === git('rev-parse', 'HEAD') ? 'in sync' : 'different')
  } else {
    optional('develop vs main (cached)', () => difference('refs/remotes/origin/main', 'refs/remotes/origin/develop'))
  }
  optional('next beta', () => `${nextVersion(version, 'beta')} (just publish beta)`)
  optional('next stable', () => `${nextVersion(version, 'stable')} (just publish stable)`)
}

function releaseCommands(version, push) {
  return [
    ['npm', 'version', version, '--no-git-tag-version'],
    ['npm', 'run', 'typecheck'],
    ['npm', 'test'],
    ['npm', 'run', 'build'],
    ['npm', 'run', 'test:package'],
    ['git', 'add', '--', ...manifests],
    ['guru', 's', '-y', '--staged', `chore: release ${version}`],
    ...(push ? [['guru', 'merge', 'main']] : []),
  ]
}

function execute([command, ...args]) {
  console.log(`$ ${commandText(command, args)}`)
  const result = run(command, args, { stdio: 'inherit' })
  if (result.status !== 0) throw failure(command, args, result)
}

function checkWorkingTree(allowChanges) {
  if (git('branch', '--show-current') !== 'develop') throw new Error('releases require the develop branch')
  if (!git('status', '--porcelain')) return
  if (!allowChanges) throw new Error('working tree is dirty; commit or stash changes, or use --allow-changes')
  if (git('diff', '--cached', '--name-only')) throw new Error('unstage existing changes before using --allow-changes')
  if (git('status', '--porcelain', '--', ...manifests)) throw new Error('package.json and package-lock.json must be clean')
}

function readJson(file) {
  return JSON.parse(readFileSync(resolve(root, file), 'utf8'))
}

function release(version, target, options) {
  const push = options.has('--push')
  const commands = releaseCommands(target, push)
  if (options.has('--dry-run')) {
    console.log(`Dry run: ${version} -> ${target}`)
    for (const [command, ...args] of commands) console.log(`$ ${commandText(command, args)}`)
    return
  }

  const allowChanges = options.has('--allow-changes')
  checkWorkingTree(allowChanges)
  const head = git('rev-parse', 'HEAD')
  const remote = originRefs()
  if (remote.get('refs/heads/develop') !== head) throw new Error('develop must match origin/develop before releasing')
  const tag = `v${target}`
  if (remote.has(`refs/tags/${tag}`) || git('tag', '--list', tag)) throw new Error(`tag ${tag} already exists`)
  if (npmView(`${packageName}@${target}`, 'version') !== null) throw new Error(`${packageName}@${target} is already on npm`)
  // Recheck after the network requests before making any changes.
  checkWorkingTree(allowChanges)
  if (git('rev-parse', 'HEAD') !== head) throw new Error('HEAD changed during release checks; run the command again')

  const files = manifests.map(file => resolve(root, file))
  const originals = files.map(file => readFileSync(file))
  const [update, typecheck, test, build, pack, stage, save, merge] = commands
  try {
    for (const command of [update, typecheck, test, build, pack]) execute(command)
    const lock = readJson('package-lock.json')
    if (readJson('package.json').version !== target || lock.version !== target || lock.packages?.['']?.version !== target) {
      throw new Error(`package.json and package-lock.json must both declare ${target}`)
    }
  } catch (error) {
    files.forEach((file, index) => writeFileSync(file, originals[index]))
    throw new Error(`${error.message}; restored package.json and package-lock.json`)
  }

  if (git('branch', '--show-current') !== 'develop' || git('rev-parse', 'HEAD') !== head || git('diff', '--cached', '--name-only')) {
    throw new Error('branch, HEAD, or staged files changed during validation; review the local version changes before continuing')
  }
  execute(stage)
  execute(save)
  if (merge) {
    execute(merge)
    console.log(`Pushed ${target} to main. The release workflow stages it on npm with dist-tag ${target.includes('-') ? 'next' : 'latest'}.`)
  } else {
    console.log(`Pushed ${target} to develop. Run \`guru merge main\` from develop to start npm staging.`)
  }
  console.log('After CI stages the package, approve it on npmjs.com under Staged Packages or run `npm stage approve <id>`.')
}

function main(args) {
  const [command = 'status', ...rest] = args
  if (['help', '-h', '--help'].includes(command) && rest.length === 0) {
    console.log(usage)
    return
  }
  if (!['status', 'beta', 'stable'].includes(command)) throw new Error(`unknown command: ${command}. See --help.`)

  let bump
  const options = new Set()
  for (const arg of rest) {
    if (command !== 'status' && bumps.includes(arg) && !bump) bump = arg
    else if (command !== 'status' && flags.includes(arg) && !options.has(arg)) options.add(arg)
    else throw new Error(`unexpected argument: ${arg}. See --help.`)
  }
  const { version } = readJson('package.json')
  if (command === 'status') showStatus(version)
  else release(version, nextVersion(version, command, bump), options)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(process.argv.slice(2)) }
  catch (error) {
    console.error(`error: ${error.message}`)
    process.exitCode = 1
  }
}
