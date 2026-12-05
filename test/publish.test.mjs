import { describe, expect, it } from 'vitest'
import { nextVersion } from '../scripts/publish.mjs'

describe('release version', () => {
  it.each([
    ['0.1.1', 'beta', undefined, '0.2.0-beta.1'],
    ['0.1.1', 'beta', 'minor', '0.2.0-beta.1'],
    ['1.2.3', 'beta', 'patch', '1.2.4-beta.1'],
    ['1.2.3', 'beta', 'major', '2.0.0-beta.1'],
    ['0.2.0-beta.1', 'beta', undefined, '0.2.0-beta.2'],
    ['0.2.0-beta.9', 'beta', 'major', '0.2.0-beta.10'],
    ['0.2.0-beta.2', 'stable', undefined, '0.2.0'],
    ['0.2.0-beta.2', 'stable', 'minor', '0.2.0'],
    ['0.1.1', 'stable', undefined, '0.1.2'],
    ['1.2.3', 'stable', 'patch', '1.2.4'],
    ['1.2.3', 'stable', 'minor', '1.3.0'],
    ['1.2.3', 'stable', 'major', '2.0.0'],
    ['0.0.0', 'beta', undefined, '0.1.0-beta.1'],
  ])('calculates %s + %s (%s) as %s', (version, command, bump, expected) => {
    expect(nextVersion(version, command, bump)).toBe(expected)
  })

  it.each(['', 'v0.1.1', '0.1', '01.2.3', '1.2.3-beta.01', '1.2.3-rc.1', '1.2.3\n', '1.2.3+build'])('rejects %j', version => {
    expect(() => nextVersion(version, 'beta')).toThrow('unsupported version')
  })

  it('rejects bumps outside the supported set', () => {
    expect(() => nextVersion('1.2.3', 'stable', 'prerelease')).toThrow('unknown bump')
  })

  it('keeps the development placeholder out of releases', () => {
    expect(() => nextVersion('0.0.0-beta.1', 'stable')).toThrow('development placeholder')
  })
})
