import { equal } from './der.js'
import type { Certificate } from './x509.js'

const anyPolicy = '2.5.29.32.0'

export interface PolicyExtensions {
  policies?: Set<string>
  mappings?: Map<string, Set<string>>
  requireExplicit?: number
  inhibitMapping?: number
  inhibitAny?: number
}

// The verifier requests anyPolicy, like tc-sign. For this user-policy set
// it suffices to track the reachable policies and their expected successors
// at each depth. No individual policy paths are returned to the caller.
export function validPolicies(chain: Certificate[]): boolean {
  let explicit = chain.length, mapping = chain.length, any = chain.length
  let expected = new Set([anyPolicy])
  let hasPolicyGraph = true
  for (let i = chain.length - 2; i >= 0; i--) {
    const c = chain[i]
    const selfIssued = equal(c.issuer, c.subject)
    const present = c.policies
    if (!present?.size) hasPolicyGraph = false
    if (explicit === 0 && !hasPolicyGraph) return false
    const current = new Set<string>()
    if (hasPolicyGraph && present) {
      for (const id of present) {
        if (id !== anyPolicy && (expected.has(anyPolicy) || expected.has(id))) current.add(id)
      }
      if (present.has(anyPolicy) && (any > 0 || (i > 0 && selfIssued))) {
        for (const id of expected) current.add(id)
      }
    }
    expected = new Set(current)
    if (i === 0) break
    if (hasPolicyGraph && c.mappings) {
      for (const issuer of c.mappings.keys()) expected.delete(issuer)
      for (const [issuer, subjects] of c.mappings) {
        if (mapping === 0) continue
        if (issuer === anyPolicy || subjects.has(anyPolicy)) return false
        if (current.has(issuer) || current.has(anyPolicy)) {
          for (const id of subjects) expected.add(id)
        }
      }
    }
    if (!selfIssued) {
      explicit = Math.max(0, explicit - 1)
      mapping = Math.max(0, mapping - 1)
      any = Math.max(0, any - 1)
    }
    explicit = Math.min(explicit, c.requireExplicit ?? explicit)
    mapping = Math.min(mapping, c.inhibitMapping ?? mapping)
    any = Math.min(any, c.inhibitAny ?? any)
  }
  return (explicit > 1 && chain[0].requireExplicit !== 0) || expected.size > 0
}
