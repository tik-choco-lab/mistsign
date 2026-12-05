/// <reference types="node" />
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'

it('recreates every byte, including formatting and the final LF', () => {
  const generator = fileURLToPath(new URL('../../scripts/gen-agreement-vectors.mjs', import.meta.url))
  execFileSync(process.execPath, [generator, '--check'], { stdio: ['ignore', 'pipe', 'pipe'] })
})

it('pins the signed preimage and ID of the draft example independently of either serializer', () => {
  const raw = readFileSync(new URL('../../test/agreement/agreement.json', import.meta.url), 'utf8')
  const vectors = JSON.parse(raw).cases
  const did = 'did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH'
  const agreementId = 'sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6'
  const preimage = '{"agreementId":"' + agreementId + '","decision":"accept","fromId":"' + did +
    '","party":"' + did + '","signedAt":"2026-12-02T00:01:00.000Z","type":"mistsign:agreement-decision","v":1}'
  const { expected } = vectors.find((v: { id: string }) => v.id === 'direct-accept')
  expect(expected.payload).toBe(preimage)
  const sig = '-fn75wHXDp2QKx0PnLEc06MykCEJXoeZKzDlA1sEO1S2gmjLw5DYsYu2VRNytIYr_ez9LBOG2eJmqo6eB_TdCA'
  const wire = preimage.replace(',"signedAt":', ',"signature":"' + sig + '","signedAt":')
  expect(createHash('sha256').update(wire).digest('hex')).toBe('5fd030eacb8233422e6ee209cd61dce1f4b1a360f6901f43e69f8bef370355b7')
  expect(expected.decisionId).toBe('sha256:' + createHash('sha256').update(wire).digest('hex'))
})
