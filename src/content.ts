import { hex } from './bytes.js'
import { MistsignError } from './errors.js'
import { Sha256 } from './sha256.js'

export type FileInput = Blob | File | Uint8Array | ReadableStream<Uint8Array>
export type ProgressCallback = (bytesRead: number) => void
export interface FileHash { size: number; sha256: string }

/** A File supplies its own name; other inputs need an explicit name. */
export function inputName(input: FileInput | undefined): string | undefined {
  if (input && 'name' in input && typeof input.name === 'string') return input.name
}

export function basename(name: string): string {
  return name.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || ''
}

export async function hashContent(input: FileInput, maxSize = Number.MAX_SAFE_INTEGER, progress?: ProgressCallback): Promise<FileHash> {
  const hash = new Sha256()
  let size = 0
  const consume = (bytes: Uint8Array): boolean => {
    if (!(bytes instanceof Uint8Array)) throw new MistsignError('content-read-error')
    size += bytes.byteLength
    if (!Number.isSafeInteger(size)) throw new MistsignError('invalid-file-size')
    if (bytes.byteLength) progress?.(size)
    if (size > maxSize) return false
    hash.update(bytes)
    return true
  }
  if (input instanceof Uint8Array) {
    if (!consume(input)) return { size, sha256: '' }
  } else {
    const stream = 'stream' in input ? input.stream() : input
    const reader = stream.getReader()
    let complete = false
    try {
      while (true) {
        const chunk = await reader.read()
        if (chunk.done) { complete = true; break }
        if (!consume(chunk.value)) return { size, sha256: '' }
      }
    } finally {
      try { if (!complete) await reader.cancel() } finally { reader.releaseLock() }
    }
  }
  return { size, sha256: hex(hash.digest()) }
}
