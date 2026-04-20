// Optional chain: if /.well-known/openid-configuration was fetched and valid,
// follow jwks_uri and report algorithm overlap / weak key findings.

import { probe } from '../fetch.js'
import { parseJson } from '../parse/json.js'

const WEAK_ALGS = new Set(['HS256', 'HS384', 'HS512', 'none', 'RS1'])

export async function chainOidc({ oidcConfig, timeoutMs, userAgent }) {
  const findings = []
  const result = { jwksUrl: null, jwks: null, declaredAlgs: [], keyAlgs: [], findings }

  if (!oidcConfig || typeof oidcConfig !== 'object') return result
  const jwksUrl = oidcConfig.jwks_uri
  result.jwksUrl = jwksUrl
  const declared = oidcConfig.id_token_signing_alg_values_supported || []
  result.declaredAlgs = declared

  if (!jwksUrl) {
    findings.push({
      severity: 'medium',
      title: 'OpenID Configuration missing jwks_uri',
      fix: 'Per OIDC Discovery 1.0, jwks_uri is required.',
    })
    return result
  }

  const r = await probe(jwksUrl, { timeoutMs, userAgent })
  if (!r.ok) {
    findings.push({
      severity: 'high',
      title: 'jwks_uri is unreachable',
      evidence: `HTTP ${r.status} at ${jwksUrl}${r.error ? ` (${r.error})` : ''}`,
      fix: 'The JWKS is required by OIDC clients to verify id_token signatures. Serve it publicly.',
    })
    return result
  }

  const j = parseJson(r.body, { expectKeys: ['keys'] })
  if (!j.valid) {
    findings.push({
      severity: 'high',
      title: 'jwks_uri returned invalid JSON',
      evidence: j.warnings.join('; '),
      fix: 'Serve a valid RFC 7517 JWK Set document.',
    })
    return result
  }
  result.jwks = j.parsed
  const keys = Array.isArray(j.parsed.keys) ? j.parsed.keys : []
  const keyAlgs = keys.map((k) => k.alg).filter(Boolean)
  result.keyAlgs = keyAlgs

  // Overlap: every alg declared in id_token_signing_alg_values_supported
  // should correspond to at least one key that can be used with that alg.
  // Rough check: kty matches alg family.
  const missing = declared.filter((a) => {
    if (a === 'none') return false
    if (a.startsWith('HS')) {
      // HS algorithms use shared secrets, keys are not published
      return false
    }
    if (a.startsWith('RS') || a.startsWith('PS')) return !keys.some((k) => k.kty === 'RSA')
    if (a.startsWith('ES')) return !keys.some((k) => k.kty === 'EC')
    if (a === 'EdDSA') return !keys.some((k) => k.kty === 'OKP')
    return false
  })
  if (missing.length) {
    findings.push({
      severity: 'low',
      title: 'OIDC declares signing algs not backed by any published key',
      evidence: `declared without key: ${missing.join(', ')}`,
      fix: 'Align id_token_signing_alg_values_supported with actual keys in jwks_uri.',
    })
  }

  const weakDeclared = declared.filter((a) => WEAK_ALGS.has(a))
  if (weakDeclared.length) {
    findings.push({
      severity: 'medium',
      title: 'OIDC declares weak signing algorithms (chain check)',
      evidence: weakDeclared.join(', '),
      fix: 'Remove HS-family / none / RS1. Algorithm confusion attacks pivot on these being available.',
    })
  }

  return result
}
