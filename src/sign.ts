import { sha256, utf8 } from './bytes.js'
import { basename, hashContent, inputName } from './content.js'
import type { FileInput, ProgressCallback } from './content.js'
import { isEd25519DidKey } from './didKey.js'
import { MistsignError } from './errors.js'
import { canonicalJson, isObject, MAX_SIGNATURE_SIZE, parseStrictJson, prettyJson } from './json.js'
import type { JsonInput } from './json.js'
import { formatTime, nowInstant, parseTime } from './time.js'
import type { TimeInput } from './time.js'
import { delegationFields, verifyDelegationAt } from './trust/delegation.js'
import type { DelegationV1 } from './trust/delegation.js'
import { signWire, verifyWire } from './wire.js'
import type { DidSigner } from './wire.js'

export const SIGNATURE_TYPE = 'tc-sign:signature'
export interface SignatureFileInfo {
  name: string
  size: number
  sha256: string
}
export interface SignatureV1 {
  type: typeof SIGNATURE_TYPE
  v: 1
  fromId: string
  file: SignatureFileInfo
  signedAt: string
  comment?: string
  delegation?: DelegationV1
  signature: string
}
export interface SignOptions {
  /** File.name by default; required for inputs without a name. */
  name?: string
  signedAt?: TimeInput
  comment?: string
  delegation?: DelegationV1
  progress?: ProgressCallback
}

/** Produce a detached tc-sign v1 signature without buffering file contents. */
export async function signFile(input: FileInput, signer: DidSigner, options: SignOptions = {}): Promise<Uint8Array> {
  const name = options.name ?? inputName(input)
  if (name === undefined) throw new MistsignError('invalid-file-info')
  const did = signer.did
  if (!isEd25519DidKey(did)) throw new MistsignError('invalid-did')
  const at = nowInstant(options.signedAt)
  // Snapshot the signed fields before waiting for file I/O or an external signer.
  const comment = options.comment
  let delegation: DelegationV1 | undefined
  if (options.delegation !== undefined) {
    delegation = delegationFields(options.delegation)
    if (!await verifyDelegationAt(delegation, at, did)) throw new MistsignError('invalid-delegation')
  }
  const file = { name: basename(name), ...await hashContent(input, Number.MAX_SAFE_INTEGER, options.progress) }
  const wire: Record<string, unknown> = { type: SIGNATURE_TYPE, v: 1, fromId: did, file, signedAt: formatTime(at) }
  if (comment !== undefined) wire.comment = comment
  if (delegation !== undefined) wire.delegation = delegation
  wire.signature = await signWire(wire, signer)
  const data = utf8.encode(prettyJson(wire))
  if (data.length > MAX_SIGNATURE_SIZE) throw new MistsignError('document-too-large')
  parseStrictJson(data, 'signature')
  return data
}

/** The SHA-256 of the entire canonical signed document, not its pretty bytes. */
export async function timestampDigest(signature: JsonInput): Promise<Uint8Array> {
  const wire = parseStrictJson(signature, 'signature')
  if (!isObject(wire) || wire.type !== SIGNATURE_TYPE || wire.v !== 1) throw new MistsignError('invalid-format')
  if (!isEd25519DidKey(wire.fromId)) throw new MistsignError('invalid-did')
  if (typeof wire.signature !== 'string') throw new MistsignError('missing-signature')
  if (!isObject(wire.file)) throw new MistsignError('invalid-file-info')
  if (typeof wire.file.size !== 'number' || !Number.isSafeInteger(wire.file.size) || wire.file.size < 0) {
    throw new MistsignError('invalid-file-size')
  }
  if (typeof wire.file.sha256 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(wire.file.sha256)) {
    throw new MistsignError('invalid-sha256')
  }
  parseTime(wire.signedAt)
  if (!await verifyWire(wire)) throw new MistsignError('signature-mismatch')
  return sha256(utf8.encode(canonicalJson(wire)))
}
