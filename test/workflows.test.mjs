import { readFileSync, readdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const dir = fileURLToPath(new URL('../.github/workflows/', import.meta.url))
const workflows = readdirSync(dir).filter(name => /\.ya?ml$/.test(name))
  .map(name => [name, readFileSync(dir + name, 'utf8').replace(/\r\n/g, '\n')])

describe('GitHub workflows', () => {
  it.each(workflows)('%s pins every action to a commit', (_name, text) => {
    const uses = [...text.matchAll(/^\s*(?:- )?uses:\s*(.+)$/gm)].map(match => match[1])
    expect(uses.length).toBeGreaterThan(0)
    for (const action of uses) expect(action).toMatch(/^[\w.-]+\/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/)
  })

  it('runs no dependency code in the job that can publish', () => {
    const text = readFileSync(dir + 'release.yml', 'utf8').replace(/\r\n/g, '\n')
    const [before, release] = text.split('\n  release:\n')
    expect(before).not.toMatch(/^\s*[\w-]+:\s*write\b/m)
    expect(release).toMatch(/id-token: write/)
    expect(release).not.toMatch(/npm (?:ci|test|run)\b|\bnpx\b/)
    expect(release).toMatch(/npm stage publish \. --ignore-scripts /)
  })
})
