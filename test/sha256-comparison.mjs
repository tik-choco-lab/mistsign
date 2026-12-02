// Reproducible SHA-256 browser/Node throughput and tree-shaken bundle comparison.
// Run with npm run bench:sha256 (install the Playwright Chromium browser first).
import { createHash } from 'node:crypto'
import { cpus, platform, release, arch } from 'node:os'
import { resolve } from 'node:path'
import { gzipSync } from 'node:zlib'
import { build, normalizePath } from 'vite'
import { chromium } from 'playwright'

const entries = {
  'mistsign': `import { Sha256 } from ${JSON.stringify(normalizePath(resolve('src/sha256.ts')))}
    export const createHasher = () => new Sha256()`,
  '@noble/hashes': `import { sha256 } from '@noble/hashes/sha2.js'
    export const createHasher = () => sha256.create()`,
  'hash-wasm': `import { createSHA256 } from 'hash-wasm'
    export async function createHasher() {
      const hash = await createSHA256()
      return { update: data => hash.update(data), digest: () => hash.digest('binary') }
    }`,
}

async function bundle(source) {
  const id = normalizePath(resolve('test/sha256-comparison.mjs'))
  const result = await build({
    configFile: false,
    logLevel: 'error',
    plugins: [{
      name: 'sha256-comparison-entry',
      enforce: 'pre',
      // Replace this script's contents in-memory for each independent build.
      load: path => normalizePath(path) === id ? source : undefined,
    }],
    build: {
      write: false,
      target: 'es2022',
      minify: 'oxc',
      sourcemap: false,
      lib: { entry: id, formats: ['es'], fileName: 'sha256' },
    },
  })
  const output = (Array.isArray(result) ? result : [result]).flatMap(r => r.output)
  if (output.length !== 1 || output[0].type !== 'chunk' || output[0].imports.length || output[0].dynamicImports.length) {
    throw new Error('Expected one self-contained JS bundle')
  }
  return Buffer.from(output[0].code)
}

// Both engines hash exactly the same deterministic 1 MiB byte sequence.
function makeChunk() {
  let seed = 0x53484132
  return Uint8Array.from({ length: 1024 * 1024 }, () => {
    seed ^= seed << 13
    seed ^= seed >>> 17
    seed ^= seed << 5
    return seed & 255
  })
}

const chunk = makeChunk()
const expected = Object.fromEntries([1, 100].map(size => {
  const hash = createHash('sha256')
  for (let i = 0; i < size; i++) hash.update(chunk)
  return [size, hash.digest('hex')]
}))

// Self-contained function: also serialized and run inside Chromium's JS engine.
async function measure({ url, expected, chunk }) {
  const { createHasher } = await import(url)
  const input = Uint8Array.from(atob(chunk), c => c.charCodeAt(0))
  const rows = []
  for (const size of [1, 100]) {
    const samples = []
    const trials = size === 1 ? 7 : 5
    for (let trial = -2; trial < trials; trial++) {
      const start = performance.now()
      const hash = await createHasher()
      for (let i = 0; i < size; i++) hash.update(input)
      const digest = hash.digest()
      const elapsed = performance.now() - start
      const hex = Array.from(digest, b => b.toString(16).padStart(2, '0')).join('')
      if (hex !== expected[size]) throw new Error(`Digest mismatch at ${size} MiB: ${hex}`)
      if (trial >= 0) samples.push(elapsed)
    }
    samples.sort((a, b) => a - b)
    const median = samples[Math.floor(samples.length / 2)]
    rows.push({ MiB: size, medianMs: +median.toFixed(2), MiBps: +(size * 1000 / median).toFixed(1) })
  }
  return rows
}

const browser = await chromium.launch({ headless: true })
try {
  console.log(JSON.stringify({ node: process.version, chromium: browser.version(),
    os: `${platform()} ${release()} ${arch()}`, cpu: cpus()[0]?.model, logicalCpus: cpus().length }, null, 2))
  const sizes = [], timings = []
  const page = await browser.newPage()
  for (const [name, source] of Object.entries(entries)) {
    const code = await bundle(source)
    sizes.push({ name, bytes: code.length, gzipBytes: gzipSync(code, { level: 9 }).length })
    const url = `data:text/javascript;base64,${code.toString('base64')}`
    // Serialize once, outside the timed region, to supply the same bytes to the page.
    const options = { url, expected, chunk: Buffer.from(chunk).toString('base64') }
    for (const row of await measure(options)) timings.push({ engine: 'Node', name, ...row })
    for (const row of await page.evaluate(measure, options)) timings.push({ engine: 'Chromium', name, ...row })
  }
  console.table(sizes)
  console.table(timings)
} finally {
  await browser.close()
}
