/// <reference types="node" />
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { it } from 'vitest'

it('recreates file-sign.json byte for byte', () => {
  const generator = fileURLToPath(new URL('../scripts/gen-file-sign-vectors.mjs', import.meta.url))
  execFileSync(process.execPath, [generator, '--check'], { stdio: ['ignore', 'pipe', 'pipe'] })
})
