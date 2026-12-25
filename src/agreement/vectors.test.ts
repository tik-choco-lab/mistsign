/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest'
import fixture from '../../test/agreement/agreement.json?raw'
import { canonicalJson, prettyJson } from '../json.js'
import { signingPayload } from '../wire.js'
import { createTestSignerFromLabel } from '../testing/index.js'
import { AgreementError, agreementId, decisionId, mergeBundles, parseProposal, signDecision,
  verifyAgreement, verifyDecision } from './index.js'
import type { AgreementOptions, AgreementResult, Choice, ContentAttachment, DecisionOptions } from './index.js'

type Input = Omit<AgreementOptions, 'contents'> & Omit<DecisionOptions, 'state'> & {
  state?: string
  mode: 'proposal' | 'verify' | 'merge' | 'decision'
  proposal?: string
  proposalBase64?: string
  bundle?: string
  bundleBase64?: string
  bundles?: string[]
  decisionDocument?: string
  decisionDocumentBase64?: string
  decision?: Choice
  seedLabel?: string
  signerSeedLabel?: string
  signedAtMs?: number
  nowMs?: number
  contents?: (ContentAttachment | { subjectId: string; chunkBase64: string; repeat: number })[]
  rootsBase64?: string[]
  timestampCapability?: 'rfc3161' | 'unsupported'
}
interface Vector {
  id: string
  input: Input
  expected: { valid?: boolean; status?: string; result?: object; errorCode?: string; [key: string]: unknown }
}
const bytes = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0))
function stream(fixture: NonNullable<Input['contents']>[number]) {
  const data = bytes('dataBase64' in fixture ? fixture.dataBase64 : fixture.chunkBase64)
  let left = 'repeat' in fixture ? fixture.repeat : 1
  return new ReadableStream<Uint8Array>({ pull(controller) {
    if (left-- > 0) controller.enqueue(data)
    else controller.close()
  } })
}
/** Which of the bundle's `timestamps` the first decision must adopt, for every case with a verified time. */
const adoptedTokens: Record<string, number> = {
  'tsa-at-deadline': 0,
  'tsa-subms-after-deadline': 0,
  'tsa-at-future-skew': 0,
  'tsa-signed-at-skew': 0,
  'tsa-signed-at-conflict': 0,
  'tsa-hour-late': 0,
  'tsa-select-earliest-good': 2,
  'revoked-at-tsa-equal': 0,
  'revoked-at-tsa-before': 0,
  'grant-proven-before-revocation': 0,
  'grant-proven-at-revocation': 0,
  'proposal-requires-verified-time': 0,
}
async function adoptedDigest(id: string, bundle: string) {
  const token = bytes(JSON.parse(bundle).timestamps[adoptedTokens[id]].tokenBase64)
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', token)), b => b.toString(16).padStart(2, '0')).join('')
}
const raw = (s?: string, encoded?: string) => s ?? bytes(encoded!)
const vectors = JSON.parse(fixture) as { version: number; category: string; cases: Vector[] }
describe('agreement v1 common vectors', () => {
  it('identifies its format and each test case', () => {
    expect(vectors.version).toBe(1)
    expect(vectors.category).toBe('agreement')
    expect(new Set(vectors.cases.map(c => c.id)).size).toBe(vectors.cases.length)
  })
  it('names the adopted token of every verified time', () => {
    const verified = vectors.cases.flatMap(({ id, expected }) =>
      ((expected.result as { decisions?: { time?: { status?: string } }[] } | undefined)?.decisions ?? [])
        .flatMap((d, i) => d.time?.status === 'verified' ? [`${id}[${i}]`] : []))
    expect(verified.sort()).toEqual(Object.keys(adoptedTokens).map(id => `${id}[0]`).sort())
  })
  for (const { id, input, expected } of vectors.cases) {
    it(id, async () => {
      async function replay() {
        switch (input.mode) {
          case 'proposal': {
            const proposal = parseProposal(raw(input.proposal, input.proposalBase64))
            return { valid: true, canonical: canonicalJson(proposal), agreementId: agreementId(proposal) }
          }
          case 'decision': {
            if (input.decisionDocument !== undefined || input.decisionDocumentBase64 !== undefined) {
              const result = await verifyDecision(input.proposal!, raw(input.decisionDocument, input.decisionDocumentBase64), { now: input.nowMs })
              return { valid: true, result }
            }
            const signer = await createTestSignerFromLabel(input.seedLabel!)
            if (input.signerSeedLabel) signer.sign = (await createTestSignerFromLabel(input.signerSeedLabel)).sign
            const opts: DecisionOptions = { signedAt: input.signedAtMs, party: input.party }
            for (const key of ['comment', 'grant', 'state', 'extensions', 'criticalExtensions'] as const) {
              if (key in input) Object.assign(opts, { [key]: input[key] })
            }
            const doc = await signDecision(input.proposal!, input.decision!, signer, opts)
            const digest = decisionId(doc)
            return { valid: true, payload: new TextDecoder().decode(signingPayload(doc)), signatureDocument: prettyJson(doc),
              decisionId: digest, timestampDigestHex: digest.slice(7), party: doc.party, leaf: doc.fromId }
          }
          case 'merge': {
            const merged = await mergeBundles(input.bundles!)
            return { valid: true, mergedBundle: prettyJson(merged), status: (await verifyAgreement(merged, { now: input.nowMs })).status }
          }
          case 'verify': {
            const { mode: _mode, bundle, bundleBase64, nowMs, contents, rootsBase64, timestampCapability, ...options } = input
            const opts: AgreementOptions = { ...options, now: nowMs, tsaRoots: rootsBase64?.map(bytes),
              timestampVerifier: timestampCapability === 'unsupported' ? null : undefined,
              contents: contents && Object.fromEntries(contents.map(c => [c.subjectId, stream(c)])) }
            const result = await verifyAgreement(raw(bundle, bundleBase64), opts)
            return { status: result.status, result }
          }
        }
      }
      if (expected.valid === false) {
        const replayed = replay()
        await expect(replayed).rejects.toBeInstanceOf(AgreementError)
        await expect(replayed).rejects.toMatchObject({ code: expected.errorCode })
      } else if (input.mode === 'verify') {
        const actual = await replay() as { status: AgreementResult['status']; result: AgreementResult }
        // The fully specified reference case checks the entire public result.
        if (id === 'all-formed') expect(actual).toEqual(expected)
        else expect(actual).toMatchObject(expected)
        expect(actual.result.status).toBe(expected.status)
        if (['formed', 'pending', 'rejected', 'expired'].includes(expected.status!)) {
          expect(actual.result.errors).toEqual([])
        }
        // Timestamp cases specify a complete time report (including absence of
        // an untrusted instant); compare this report without partial matching.
        const wanted = (expected.result as { decisions?: { time?: object }[] } | undefined)?.decisions
        if (wanted) {
          expect(actual.result).toHaveProperty('decisions')
          if (!('decisions' in actual.result)) throw new Error('Missing decision reports')
          for (let i = 0; i < wanted.length; i++) {
            const time = wanted[i].time
            if (time && 'rejectedTokens' in time) {
              expect(actual.result.decisions[i].time).toEqual(
                id in adoptedTokens ? { ...time, tokenDigest: await adoptedDigest(id, input.bundle!) } : time)
            }
          }
        }
      } else expect(await replay()).toEqual(expected)
    })
  }

  it('uses built-in RFC 3161 verification for verifyDecision attachments as well', async () => {
    const { input } = vectors.cases.find(c => c.id === 'proposal-requires-verified-time')!
    const bundle = JSON.parse(input.bundle!)
    expect(await verifyDecision(bundle.proposal, bundle.decisions[0], { now: input.nowMs, tsaRoots: input.rootsBase64!.map(bytes) },
      { timestamps: bundle.timestamps })).toMatchObject({
      eligible: true, exclusions: [], time: { source: 'timestamp', status: 'verified', at: '2026-12-02T00:01:00Z' },
    })
  })
})
