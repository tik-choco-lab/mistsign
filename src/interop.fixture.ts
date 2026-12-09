// Shared by the interop tests; excluded from the build.
import { prettyJson } from './json.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { signWire } from './wire.js'

export const REVOKED_AT = '2026-12-09T14:00:00.000Z'

/**
 * The tc-sign:revocation document a root must issue to revoke a leaf. MISTL
 * cannot issue one yet; this is the format its root key would have to sign.
 */
export async function testRevocation(issuerLabel: string, leaf: string) {
  const issuer = await createTestSignerFromLabel(issuerLabel)
  const wire: Record<string, unknown> = {
    type: 'tc-sign:revocation', v: 1, fromId: issuer.did, issuedAt: REVOKED_AT,
    revoked: [{ leaf, revokedAt: REVOKED_AT, reason: 'key compromised' }],
  }
  wire.signature = await signWire(wire, issuer)
  return { wire, text: prettyJson(wire) }
}
