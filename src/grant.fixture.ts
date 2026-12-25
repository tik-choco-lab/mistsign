// Shared by tests; excluded from the build. The library itself never issues grants, state records or delegations.
import { base64url, hex, sha256, utf8 } from './bytes.js'
import { canonicalJson, parseStrictJson, prettyJson, signFile } from './index.js'
import type { DidSigner, SignOptions } from './index.js'
import type { DelegationV1, GrantV1, StateV1 } from './trust/index.js'

export const DAY = 86_400_000
const signRecord = async (domain: string, signer: DidSigner, body: object) =>
  base64url(await signer.sign(utf8.encode(domain + '\n' + canonicalJson(body))))

export async function issueGrant(root: DidSigner, holder: string, at: number, more: Partial<GrantV1> = {}): Promise<GrantV1> {
  const body: Omit<GrantV1, 'sig'> = { t: 'mist-grant', v: 1, id: '20'.repeat(16), iss: root.did, aud: holder, rel: 'device',
    use: 'file-sign', act: ['sign'], res: '*', nbf: at, exp: at + 7 * DAY, par: null, ...more }
  return { ...body, sig: await signRecord('mist-grant/v1', root, body) }
}
export async function issueState(root: DidSigner, devices: string[], at: number, more: Partial<StateV1> = {}): Promise<StateV1> {
  const body: Omit<StateV1, 'sig'> = { t: 'mist-state', v: 1, root: root.did, seq: 1, ts: at, prev: null, next: null, pred: null,
    devices: [...devices].sort().map(did => ({ did, kind: 'browser' as const, added: at })), revoked: { devices: [], grants: [] }, ...more }
  return { ...body, sig: await signRecord('mist-state/v1', root, body) }
}
export async function issueDelegation(root: DidSigner, leaf: string, iat: number, exp: number): Promise<DelegationV1> {
  const unsigned = { v: 1 as const, root: root.did, leaf, iat: new Date(iat).toISOString(), exp: new Date(exp).toISOString() }
  return { ...unsigned, sig: base64url(await root.sign(utf8.encode(canonicalJson(unsigned)))) }
}
/** Sign a `.tcsig` with arbitrary extra fields, which signFile refuses to do. */
export async function signRaw(content: Uint8Array, signer: DidSigner, options: SignOptions, fields: Record<string, unknown>): Promise<string> {
  const plain = parseStrictJson(await signFile(content, signer, options)) as Record<string, unknown>
  const { signature: _, ...unsigned } = { ...plain, ...fields }
  return prettyJson({ ...unsigned, signature: base64url(await signer.sign(utf8.encode(canonicalJson(unsigned)))) })
}
export const didHash = async (did: string) => hex(await sha256(utf8.encode(did)))
