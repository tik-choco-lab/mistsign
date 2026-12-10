// Keeps the agent-facing docs (llms.txt, skills/, AGENTS.md, READMEs) in step with the code and
// the package version: every named entry point and export must exist, every relative link must
// resolve, version pins must match package.json, and the documented round trip must behave as stated.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const read = file => readFileSync(join(root, file), 'utf8')
const skillFiles = readdirSync(join(root, 'skills'), { recursive: true })
  .map(file => join('skills', String(file))).filter(file => file.endsWith('.md'))
const agentDocs = ['llms.txt', 'AGENTS.md', ...skillFiles]
const allDocs = [...agentDocs, 'README.md', 'README.ja.md', 'README.zh.md', 'docs/INTEGRATION.md']

const modules = {
  '.': () => import('../src/index.ts'),
  './trust': () => import('../src/trust/index.ts'),
  './agreement': () => import('../src/agreement/index.ts'),
  './transport': () => import('../src/transport/index.ts'),
  './timestamp': () => import('../src/timestamp/index.ts'),
  './elements': () => import('../src/elements/index.ts'),
  './preact': () => import('../src/preact/index.ts'),
  './testing': () => import('../src/testing/index.ts'),
}
const planned = ['./transport', './elements', './preact']
const subpathOf = spec => spec === pkg.name ? '.' : '.' + spec.slice(pkg.name.length)

// Type-only exports are not visible at runtime; collect them from the sources.
function sourceTypeNames() {
  const names = new Set()
  for (const file of readdirSync(join(root, 'src'), { recursive: true })) {
    if (!String(file).endsWith('.ts')) continue
    const text = readFileSync(join(root, 'src', String(file)), 'utf8')
    for (const m of text.matchAll(/export\s+(?:type|interface)\s+(\w+)/g)) names.add(m[1])
    for (const m of text.matchAll(/export\s+type\s*\{([^}]*)\}/g)) {
      for (const n of m[1].split(',')) names.add(n.trim().split(/\s+as\s+/).at(-1))
    }
  }
  return names
}
const typeNames = sourceTypeNames()

describe('agent docs', () => {
  it('are shipped in the npm package', () => {
    expect(pkg.files).toEqual(expect.arrayContaining(['llms.txt', 'skills', 'docs']))
  })

  it('have Agent Skills front matter whose name matches the directory', () => {
    for (const file of skillFiles.filter(f => f.endsWith('SKILL.md'))) {
      const front = /^---\n([\s\S]*?)\n---\n/.exec(read(file))
      expect(front, file).not.toBeNull()
      const name = /^name: (.+)$/m.exec(front[1])?.[1]
      expect(name, file).toBe(file.split(/[\\/]/).at(-2))
      expect(name).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/)
      expect(/^description: (.+)$/m.exec(front[1])?.[1].length ?? 0, file).toBeGreaterThan(20)
    }
  })

  it('link only to files that exist', () => {
    for (const file of allDocs) {
      for (const [, target] of read(file).matchAll(/\]\(([^)\s]+)\)/g)) {
        if (/^(https?:|mailto:|#)/.test(target)) continue
        const path = resolve(root, dirname(file), decodeURIComponent(target.split('#')[0]))
        expect(existsSync(path), `${file} links to missing ${relative(root, path)}`).toBe(true)
      }
      // Absolute links to this repository's main branch must point at files in this checkout.
      for (const [, target] of read(file).matchAll(/https:\/\/github\.com\/tik-choco-lab\/mistsign\/blob\/main\/([^)#\s]+)/g)) {
        expect(existsSync(join(root, target)), `${file} links to missing ${target}`).toBe(true)
      }
    }
  })

  it('pin only the version in package.json', () => {
    const pins = [/@tik-choco\/mistsign@(\d[\w.+-]*)/g, /`@tik-choco\/mistsign`\s+v?(\d+\.\d+\.\d+[\w.+-]*)/g,
      /mistsign\s+v(\d+\.\d+\.\d+[\w.+-]*)/g]
    for (const file of allDocs) {
      for (const pattern of pins) {
        for (const [match, version] of read(file).matchAll(pattern)) {
          expect(version, `${file}: ${match}`).toBe(pkg.version)
        }
      }
    }
  })

  it('name only entry points and exports that exist', async () => {
    const exported = {}
    for (const [subpath, load] of Object.entries(modules)) exported[subpath] = new Set(Object.keys(await load()))
    expect(Object.keys(modules).sort()).toEqual(Object.keys(pkg.exports).filter(s => !s.endsWith('.css')).sort())
    const has = (subpath, name) => exported[subpath].has(name) || typeNames.has(name)

    for (const file of agentDocs) {
      const text = read(file)
      for (const [, spec] of text.matchAll(/@tik-choco\/mistsign(\/[\w.-]+)?(?![\w/@-])/g)) {
        const subpath = spec ? '.' + spec : '.'
        expect(subpath in pkg.exports, `${file} names missing entry point ${subpath}`).toBe(true)
      }
      // import { a, type B } from '@tik-choco/mistsign/x'
      for (const [, names, spec] of text.matchAll(/import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*'([^']+)'/g)) {
        if (!spec.startsWith(pkg.name)) continue
        for (const raw of names.split(',')) {
          const name = raw.trim().replace(/^type\s+/, '').split(/\s+as\s+/)[0]
          if (name) expect(has(subpathOf(spec), name), `${file}: ${name} is not exported from ${spec}`).toBe(true)
        }
      }
      // "- `@tik-choco/mistsign/x`: `fnA`, `fnB(...)`" lists in llms.txt
      for (const [, spec, rest] of text.matchAll(/^- `(@tik-choco\/mistsign[\w/-]*)`: (.+)$/gm)) {
        for (const [, name] of rest.replace(/ \([^)]*\)/g, "").matchAll(/`([a-zA-Z]\w*)(?:\([^`]*\))?`/g)) {
          expect(has(subpathOf(spec), name), `${file}: ${name} is not exported from ${spec}`).toBe(true)
        }
      }
      // Bare calls such as `signFile(input, ...)` refer to the root or a documented subpath.
      for (const [, name] of text.matchAll(/`([a-z]\w+)\(/g)) {
        expect(Object.values(exported).some(set => set.has(name)), `${file}: ${name}() is not exported`).toBe(true)
      }
    }
  })

  it('describe planned entry points as planned until they export something', async () => {
    for (const subpath of planned) {
      const runtime = Object.keys(await modules[subpath]())
      const docs = read('llms.txt')
      if (runtime.length === 0) expect(docs).toMatch(new RegExp('`' + subpath.replace('.', '\\.') + '`[^\\n]*planned'))
      else expect(docs, `${subpath} now exports ${runtime.join(', ')}; update llms.txt, the skill and the READMEs`).not.toMatch(/planned and currently empty/)
    }
    expect(statSync(join(root, 'src/preact/ui.css')).size).toBeLessThan(200)
  })
})

describe('documented round trip', () => {
  it('behaves as llms.txt and the skill state', async () => {
    const { signFile, verify } = await import('../src/index.ts')
    const { createTestSignerFromLabel } = await import('../src/testing/index.ts')
    const signer = await createTestSignerFromLabel('check')
    const content = new TextEncoder().encode('agent docs check\n')
    const signature = await signFile(content, signer, { name: 'a.txt' })
    const check = (bytes, options) => verify({ signature, content: bytes, contentName: 'a.txt', options })

    expect(await check(content, { expect: signer.did })).toMatchObject({ status: 'verified', exitCode: 0 })
    expect(await check(content, {})).toMatchObject({ status: 'signer-unconfirmed', exitCode: 0 })
    const tampered = content.slice()
    tampered[0] ^= 1
    expect(await check(tampered, { expect: signer.did })).toMatchObject({ status: 'invalid', exitCode: 2 })
  })

  it('forms the agreement shown in the skill', async () => {
    const { createProposal, signDecision, createBundle, verifyAgreement, agreementId } = await import('../src/agreement/index.ts')
    const { createTestSignerFromLabel } = await import('../src/testing/index.ts')
    const [alice, bob] = await Promise.all(['alice', 'bob'].map(label => createTestSignerFromLabel('agent-docs/' + label)))
    const proposal = createProposal({
      purpose: 'org.example:publish', createdAt: new Date().toISOString(), subjects: [],
      parties: [{ did: alice.did, role: 'reviewer' }, { did: bob.did, role: 'reviewer' }],
      terms: { mode: 'inline', mediaType: 'text/plain', text: 'Publish this revision.' },
      formation: { mode: 'roles', required: { reviewer: 2 } }, timePolicy: 'self-declared-ok',
    })
    const decisions = [await signDecision(proposal, 'accept', alice), await signDecision(proposal, 'accept', bob)]
    const result = await verifyAgreement(await createBundle(proposal, decisions), { expectedAgreementId: agreementId(proposal) })
    expect(result.status).toBe('formed')
    const pending = await verifyAgreement(await createBundle(proposal, decisions.slice(0, 1)))
    expect(pending.status).toBe('pending')
  })
})
