// Fixture generator only. Reuse tc-sign's PUBLIC vector CA/certificate chain and CMS
// layout. Replace TSTInfo, its authenticated messageDigest and the P-256 signature.
import assert from 'node:assert/strict'
import { createECDH, createHash, createHmac, verify, X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'

const sha = bytes => createHash('sha256').update(bytes).digest()
const template = JSON.parse(readFileSync(new URL('../test/vectors/verify.json', import.meta.url), 'utf8'))
  .cases.find(c => c.id === 'timestamp-verified').input
export const rootsBase64 = template.rootsBase64

function parseDER(bytes) {
  let offset = 0
  function item() {
    const tag = bytes[offset++]
    let length = bytes[offset++]
    if (length & 128) {
      const width = length & 127
      length = bytes.readUIntBE(offset, width)
      offset += width
    }
    const end = offset + length
    assert.ok(end <= bytes.length)
    if (tag & 32) {
      const children = []
      while (offset < end) children.push(item())
      assert.equal(offset, end)
      return { tag, children }
    }
    const value = bytes.subarray(offset, end)
    offset = end
    return { tag, value }
  }
  const root = item()
  assert.equal(offset, bytes.length)
  return root
}

function der({ tag, value, children }) {
  const body = children ? Buffer.concat(children.map(der)) : value
  const length = body.length
  const prefix = length < 128 ? [length] : length < 256 ? [129, length] : [130, length >> 8, length & 255]
  return Buffer.concat([Buffer.from([tag, ...prefix]), body])
}

// RFC 6979 for the public fixture key, using OpenSSL's P-256 multiplication.
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
const integer = bytes => BigInt('0x' + bytes.toString('hex'))
const octets = n => Buffer.from(n.toString(16).padStart(64, '0'), 'hex')
const hmac = (key, ...parts) => createHmac('sha256', key).update(Buffer.concat(parts)).digest()
function signature(payload) {
  const key = sha('mistsign-vector/tsa/tsa')
  const z = integer(sha(payload))
  let k = Buffer.alloc(32), v = Buffer.alloc(32, 1)
  for (const byte of [0, 1]) {
    k = hmac(k, v, Buffer.from([byte]), key, octets(z % order))
    v = hmac(k, v)
  }
  const nonce = integer(hmac(k, v))
  assert.ok(nonce > 0n && nonce < order)
  const curve = createECDH('prime256v1')
  curve.setPrivateKey(octets(nonce))
  const r = integer(curve.getPublicKey().subarray(1, 33)) % order
  let a = nonce, b = order, x = 1n, y = 0n
  while (b) {
    const q = a / b
    ;[a, b] = [b, a % b]
    ;[x, y] = [y, x - q * y]
  }
  const s = ((x + order) * (z + r * integer(key))) % order
  return der({ tag: 48, children: [r, s].map(n => {
    let bytes = octets(n)
    while (bytes.length > 1 && bytes[0] === 0) bytes = bytes.subarray(1)
    if (bytes[0] >= 128) bytes = Buffer.concat([Buffer.from([0]), bytes])
    return { tag: 2, value: bytes }
  }) })
}
export function issueToken(digestHex, at) {
  const cms = parseDER(Buffer.from(template.timestampBase64, 'base64'))
  const sd = cms.children[1].children[0].children
  const encapsulated = sd[2].children[1].children[0]
  const info = parseDER(encapsulated.value)
  info.children[2].children[1].value = Buffer.from(digestHex, 'hex')
  const generalized = at.replace(/[-:T]/g, '').replace(/(\.\d*?)0+Z$/, '$1Z').replace('.Z', 'Z')
  info.children[4].value = Buffer.from(generalized)
  encapsulated.value = der(info)
  const signer = sd.at(-1).children[0].children
  const attrs = signer[3]
  const md = attrs.children.find(attr => attr.children[0].value.toString('hex') === '2a864886f70d010904')
  md.children[1].children[0].value = sha(encapsulated.value)
  const payload = der({ ...attrs, tag: 49 })
  signer[5].value = signature(payload)
  const tsa = sd[3].children.map(c => new X509Certificate(der(c))).find(c => c.subject === 'CN=Vector Test TSA')
  assert.ok(verify('sha256', payload, tsa.publicKey, signer[5].value))
  return der(cms).toString('base64')
}
