// Shared by the interop tests; excluded from the build.
import { prettyJson } from './json.js'
import { createTestSignerFromLabel } from './testing/index.js'
import { signWire } from './wire.js'

export const REVOKED_AT = '2026-12-09T14:00:00.000Z'

/**
 * The tc-sign:revocation document a root issues to revoke leaves, in the form
 * `mistl key revoke` and `mistsign key revoke` sign. Pass several entries for a
 * cumulative document (MISTL carries every earlier entry into the newest one).
 */
export async function testRevocation(
  issuerLabel: string,
  leaves: string | readonly { leaf: string; revokedAt: string }[],
  issuedAt = REVOKED_AT,
) {
  const issuer = await createTestSignerFromLabel(issuerLabel)
  const entries = typeof leaves === 'string' ? [{ leaf: leaves, revokedAt: REVOKED_AT }] : leaves
  const wire: Record<string, unknown> = {
    type: 'tc-sign:revocation', v: 1, fromId: issuer.did, issuedAt,
    revoked: entries.map(entry => ({ ...entry, reason: 'key compromised' })),
  }
  wire.signature = await signWire(wire, issuer)
  return { wire, text: prettyJson(wire) }
}
