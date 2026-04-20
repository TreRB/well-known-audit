// Per-resource oversharing heuristics.
//
// Each resource's heuristic receives { probeResult, parsed } and returns
// { summary, findings[] } where each finding is:
//   { severity: 'info'|'low'|'medium'|'high'|'critical',
//     title, evidence, fix }

import { parseJson } from '../parse/json.js'
import { parseText, validateSecurityTxt } from '../parse/text.js'
import { parseAasa, flagSuspiciousBundleIds } from '../parse/aasa.js'

const WEAK_OIDC_ALGS = new Set(['HS256', 'HS384', 'HS512', 'none', 'RS1'])

// Registry of handlers keyed by registry entry `oversharingKey`.
export const HANDLERS = {
  'security.txt': securityTxtHandler,
  'change-password': changePasswordHandler,
  'openid-configuration': openidConfigHandler,
  'oauth-authorization-server': oauthMetaHandler,
  jwks: jwksHandler,
  'mta-sts': mtaStsHandler,
  assetlinks: assetlinksHandler,
  aasa: aasaHandler,
  'matrix-server': matrixServerHandler,
  'matrix-client': matrixClientHandler,
  webfinger: webfingerHandler,
  'dnt-policy': plainTextHandler,
  gpc: gpcHandler,
  nodeinfo: nodeinfoHandler,
  'host-meta': hostMetaHandler,
  bimi: bimiHandler,
  'traffic-advice': trafficAdviceHandler,
  'acme-challenge': acmeChallengeHandler,
  'pki-validation': pkiValidationHandler,
  'ai.txt': plainTextHandler,
  'security.well-known': legacySecurityHandler,
  robots: robotsHandler,
  humans: plainTextHandler,
  sitemap: plainTextHandler,
}

// ---------- dispatcher ----------
export function analyze(entry, probeResult) {
  const handler = HANDLERS[entry.oversharingKey] || genericHandler
  try {
    return handler({ entry, probeResult })
  } catch (err) {
    return {
      summary: 'analysis error: ' + err.message,
      findings: [],
      parsed: null,
    }
  }
}

// ---------- generic ----------
function genericHandler({ probeResult }) {
  return {
    summary: probeResult.ok ? `HTTP ${probeResult.status}` : `HTTP ${probeResult.status}`,
    findings: [],
    parsed: null,
  }
}

// ---------- security.txt ----------
function securityTxtHandler({ probeResult }) {
  const parsed = parseText(probeResult.body)
  const findings = validateSecurityTxt(parsed)

  // Oversharing: Contact email giving away internal infra paths, like
  // "contact: security@example-internal-test.corp"
  const contacts = parsed.directives.contact || []
  for (const c of contacts) {
    if (/internal|dev|test|staging/i.test(c)) {
      findings.push({
        severity: 'low',
        title: 'security.txt Contact directive references internal-looking host',
        evidence: c,
        fix: 'Avoid leaking internal infrastructure names in public contact addresses.',
      })
    }
  }
  const expires = parsed.directives.expires?.[0]
  const summary = expires ? `well-formed, expires ${expires}` : `present — ${findings.length} issue(s)`
  return { summary, findings, parsed }
}

// ---------- change-password ----------
function changePasswordHandler({ probeResult }) {
  const findings = []
  // Expected: 302/303/301 to the account password reset page, OR a 200 with a form.
  if (probeResult.status >= 300 && probeResult.status < 400) {
    const last = probeResult.redirectChain.at(-1)
    const dest = last?.to
    return {
      summary: `${probeResult.status} -> ${dest || 'no Location header'}`,
      findings,
      parsed: { redirect: dest },
    }
  }
  if (probeResult.status === 200) {
    return {
      summary: '200 (inline password change form)',
      findings,
      parsed: null,
    }
  }
  if (probeResult.status === 404) {
    return {
      summary: 'absent',
      findings: [
        {
          severity: 'info',
          title: '/.well-known/change-password not served',
          fix: 'Serve a redirect to your password change page. Password managers use this to auto-land users there.',
        },
      ],
      parsed: null,
    }
  }
  return { summary: `HTTP ${probeResult.status}`, findings, parsed: null }
}

// ---------- openid-configuration ----------
function openidConfigHandler({ probeResult }) {
  const findings = []
  const expectKeys = [
    'issuer',
    'authorization_endpoint',
    'token_endpoint',
    'jwks_uri',
    'id_token_signing_alg_values_supported',
  ]
  const j = parseJson(probeResult.body, { expectKeys })
  if (!j.valid) {
    return { summary: 'invalid JSON', findings: [], parsed: j }
  }
  const cfg = j.parsed
  for (const m of j.missingKeys) {
    findings.push({
      severity: 'medium',
      title: `OpenID Configuration missing required field: ${m}`,
      fix: 'Per OIDC Discovery 1.0, this field is required.',
    })
  }

  const algs = cfg.id_token_signing_alg_values_supported || []
  const weak = algs.filter((a) => WEAK_OIDC_ALGS.has(String(a)))
  if (weak.length) {
    findings.push({
      severity: 'medium',
      title: 'OpenID Configuration advertises weak signing algorithms',
      evidence: `id_token_signing_alg_values_supported contains ${weak.join(', ')}`,
      fix: 'Remove HS256/HS384/HS512/none/RS1 unless specifically needed. Algorithm-confusion surface.',
    })
  }

  // Surface interesting endpoints for later chained recon.
  const summary = `issuer ${cfg.issuer || '?'}, ${algs.length} algs`
  return { summary, findings, parsed: cfg }
}

// ---------- oauth-authorization-server ----------
function oauthMetaHandler({ probeResult }) {
  const findings = []
  const expectKeys = ['issuer', 'authorization_endpoint', 'token_endpoint']
  const j = parseJson(probeResult.body, { expectKeys })
  if (!j.valid) return { summary: 'invalid JSON', findings, parsed: j }
  const cfg = j.parsed
  for (const m of j.missingKeys) {
    findings.push({
      severity: 'medium',
      title: `OAuth AS metadata missing required field: ${m}`,
      fix: 'Per RFC 8414 §2, this field is required.',
    })
  }

  // Dynamic client registration is a known attack surface (spec-compliant but worth noting)
  if (cfg.registration_endpoint) {
    findings.push({
      severity: 'info',
      title: 'OAuth Authorization Server exposes dynamic client registration',
      evidence: `registration_endpoint: ${cfg.registration_endpoint}`,
      fix: 'Confirm registration is gated (initial access token) if not intended for open clients.',
    })
  }

  const algs = cfg.token_endpoint_auth_signing_alg_values_supported || []
  const weak = algs.filter((a) => WEAK_OIDC_ALGS.has(String(a)))
  if (weak.length) {
    findings.push({
      severity: 'medium',
      title: 'OAuth AS advertises weak signing algorithms',
      evidence: `token_endpoint_auth_signing_alg_values_supported contains ${weak.join(', ')}`,
      fix: 'Remove HS-family algorithms from token endpoint auth unless specifically required.',
    })
  }

  return { summary: `issuer ${cfg.issuer || '?'}`, findings, parsed: cfg }
}

// ---------- jwks ----------
function jwksHandler({ probeResult }) {
  const findings = []
  const j = parseJson(probeResult.body, { expectKeys: ['keys'] })
  if (!j.valid) return { summary: 'invalid JSON', findings, parsed: j }
  const keys = Array.isArray(j.parsed?.keys) ? j.parsed.keys : []
  if (!keys.length) {
    findings.push({
      severity: 'medium',
      title: 'JWKS has no keys',
      fix: 'Publish at least one active public key.',
    })
  }
  // Too many keys — indicates lack of rotation discipline
  if (keys.length > 10) {
    findings.push({
      severity: 'low',
      title: `JWKS contains ${keys.length} keys`,
      evidence: `${keys.length} JWK entries`,
      fix: 'Rotate keys on a schedule and prune old keys after all issued tokens expire.',
    })
  }
  // Weak algs declared
  for (const k of keys) {
    if (k && typeof k === 'object' && WEAK_OIDC_ALGS.has(String(k.alg))) {
      findings.push({
        severity: 'medium',
        title: `JWKS contains a key with weak alg: ${k.alg}`,
        evidence: `kid=${k.kid || '?'} alg=${k.alg}`,
        fix: 'Remove HS-family keys from a public JWKS. HS = shared secret; a public JWKS should be asymmetric only.',
      })
    }
    // Oversized modulus check (RSA < 2048 = weak)
    if (k && k.kty === 'RSA' && typeof k.n === 'string') {
      const bits = base64UrlBits(k.n)
      if (bits && bits < 2048) {
        findings.push({
          severity: 'high',
          title: `JWKS contains weak RSA key (${bits}-bit)`,
          evidence: `kid=${k.kid || '?'} n-length ~${bits} bits`,
          fix: 'Rotate to RSA 2048+ or ECDSA P-256+.',
        })
      }
    }
  }
  return { summary: `${keys.length} key(s)`, findings, parsed: j.parsed }
}

function base64UrlBits(s) {
  try {
    const b = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64')
    return b.length * 8
  } catch {
    return null
  }
}

// ---------- mta-sts ----------
function mtaStsHandler({ probeResult }) {
  const parsed = parseText(probeResult.body)
  const findings = []
  const version = parsed.directives.version?.[0]
  const mode = parsed.directives.mode?.[0]
  const maxAge = parsed.directives.max_age?.[0]

  if (version !== 'STSv1') {
    findings.push({
      severity: 'medium',
      title: 'MTA-STS policy missing or wrong version',
      evidence: `version=${version || 'absent'}`,
      fix: 'First line must be "version: STSv1".',
    })
  }
  if (!mode) {
    findings.push({
      severity: 'medium',
      title: 'MTA-STS missing mode directive',
      fix: 'Set mode: enforce (preferred) or testing / none.',
    })
  } else if (mode === 'none') {
    findings.push({
      severity: 'low',
      title: 'MTA-STS mode is "none"',
      evidence: `mode=${mode}`,
      fix: 'Move to testing, then enforce.',
    })
  }
  if (!maxAge) {
    findings.push({
      severity: 'low',
      title: 'MTA-STS missing max_age directive',
      fix: 'Set max_age (seconds) per RFC 8461 §3.2.',
    })
  }
  return { summary: mode ? `mode=${mode}` : 'present', findings, parsed }
}

// ---------- assetlinks ----------
function assetlinksHandler({ probeResult }) {
  const j = parseJson(probeResult.body)
  const findings = []
  if (!j.valid) return { summary: 'invalid JSON', findings, parsed: j }
  const arr = Array.isArray(j.parsed) ? j.parsed : []
  const pkgs = []
  for (const s of arr) {
    const p = s?.target?.package_name
    if (typeof p === 'string') pkgs.push(p)
  }
  const sus = pkgs.filter((p) => /internal|dev|test|staging|qa|debug|beta|unreleased/i.test(p))
  if (sus.length) {
    findings.push({
      severity: 'medium',
      title: 'assetlinks.json exposes internal-looking package names',
      evidence: sus.join(', '),
      fix: 'Remove non-production package names from production assetlinks.json.',
    })
  }
  return { summary: `${pkgs.length} package(s)`, findings, parsed: j.parsed }
}

// ---------- aasa ----------
function aasaHandler({ probeResult }) {
  const p = parseAasa(probeResult.body)
  const findings = []
  if (!p.valid && p.signed) {
    return {
      summary: 'signed AASA (not validated)',
      findings,
      parsed: p,
    }
  }
  if (!p.valid) {
    return { summary: 'invalid JSON', findings, parsed: p }
  }
  const sus = flagSuspiciousBundleIds(p.appIDs)
  if (sus.length) {
    findings.push({
      severity: 'medium',
      title: 'Oversharing via AASA: internal / unreleased bundle IDs exposed',
      evidence: sus.map((s) => s.id).join(', '),
      fix: 'Remove app IDs you do not want public from apple-app-site-association. This is the Apple pattern that leaked unreleased app names.',
    })
  }
  return { summary: `${p.appIDs.length} app ID(s)`, findings, parsed: p }
}

// ---------- matrix ----------
function matrixServerHandler({ probeResult }) {
  const j = parseJson(probeResult.body, { expectKeys: ['m.server'] })
  if (!j.valid) return { summary: 'invalid JSON', findings: [], parsed: j }
  return {
    summary: `federation host: ${j.parsed['m.server'] || '?'}`,
    findings: [],
    parsed: j.parsed,
  }
}
function matrixClientHandler({ probeResult }) {
  const j = parseJson(probeResult.body, { expectKeys: ['m.homeserver'] })
  if (!j.valid) return { summary: 'invalid JSON', findings: [], parsed: j }
  return {
    summary: `homeserver: ${j.parsed['m.homeserver']?.base_url || '?'}`,
    findings: [],
    parsed: j.parsed,
  }
}

// ---------- webfinger ----------
function webfingerHandler({ probeResult }) {
  const findings = []
  if (probeResult.status === 200) {
    // 200 without a resource= param usually means it blindly responds — either
    // (a) wildcard leak, or (b) friendly default. Worth noting.
    findings.push({
      severity: 'low',
      title: 'WebFinger returns 200 with no resource= parameter',
      fix: 'Per RFC 7033, respond 400 when resource= is missing. A blanket 200 can enable enumeration.',
    })
  }
  return { summary: `HTTP ${probeResult.status}`, findings, parsed: null }
}

// ---------- plain text noop ----------
function plainTextHandler({ probeResult }) {
  const parsed = parseText(probeResult.body)
  const summary = `${parsed.lines.filter(Boolean).length} line(s)`
  return { summary, findings: [], parsed }
}

// ---------- gpc ----------
function gpcHandler({ probeResult }) {
  const j = parseJson(probeResult.body, { expectKeys: ['gpc'] })
  if (!j.valid) return { summary: 'invalid JSON', findings: [], parsed: j }
  return {
    summary: `gpc=${j.parsed.gpc}`,
    findings: [],
    parsed: j.parsed,
  }
}

// ---------- nodeinfo ----------
function nodeinfoHandler({ probeResult }) {
  const j = parseJson(probeResult.body, { expectKeys: ['links'] })
  if (!j.valid) return { summary: 'invalid JSON', findings: [], parsed: j }
  const links = Array.isArray(j.parsed.links) ? j.parsed.links : []
  return { summary: `${links.length} link(s)`, findings: [], parsed: j.parsed }
}

// ---------- host-meta ----------
function hostMetaHandler({ probeResult }) {
  // XML or JSON (json variant). Just surface size.
  const size = (probeResult.body || '').length
  return { summary: `${size} bytes`, findings: [], parsed: null }
}

// ---------- bimi ----------
function bimiHandler({ probeResult }) {
  return { summary: 'present', findings: [], parsed: null }
}

// ---------- traffic-advice ----------
function trafficAdviceHandler({ probeResult }) {
  const j = parseJson(probeResult.body)
  if (!j.valid) return { summary: 'invalid JSON', findings: [], parsed: j }
  return { summary: 'present', findings: [], parsed: j.parsed }
}

// ---------- ACME / PKI validation probes ----------
function acmeChallengeHandler({ probeResult }) {
  const findings = []
  if (probeResult.status === 200 && probeResult.body) {
    findings.push({
      severity: 'high',
      title: 'ACME challenge path returns 200 for arbitrary token',
      evidence: `GET ${probeResult.finalUrl} -> 200 (${probeResult.body.length} bytes)`,
      fix: 'Only serve /.well-known/acme-challenge/<token> for tokens actively requested by an ACME client. Wildcard 200 responses can enable CA trick / TLS cert hijacking.',
    })
  }
  return { summary: `HTTP ${probeResult.status}`, findings, parsed: null }
}
function pkiValidationHandler({ probeResult }) {
  const findings = []
  if (probeResult.status === 200 && probeResult.body) {
    findings.push({
      severity: 'medium',
      title: 'PKI validation path returns 200 for arbitrary filename',
      evidence: `GET ${probeResult.finalUrl} -> 200`,
      fix: 'Only serve /.well-known/pki-validation/<filename> for validation tokens actively requested by the CA.',
    })
  }
  return { summary: `HTTP ${probeResult.status}`, findings, parsed: null }
}

// ---------- legacy security.well-known ----------
function legacySecurityHandler({ probeResult }) {
  const findings = []
  if (probeResult.status === 200) {
    findings.push({
      severity: 'info',
      title: 'Legacy /security.well-known path returns 200',
      fix: 'Use /.well-known/security.txt per RFC 9116 instead of legacy locations.',
    })
  }
  return { summary: `HTTP ${probeResult.status}`, findings, parsed: null }
}

// ---------- robots ----------
function robotsHandler({ probeResult }) {
  const parsed = parseText(probeResult.body)
  const findings = []
  // Look for Disallow: lines that leak admin paths
  const suspiciousPaths = []
  for (const line of parsed.lines) {
    const m = /^Disallow:\s*(.+)$/i.exec(line)
    if (!m) continue
    const path = m[1].trim()
    if (/admin|internal|private|staff|backdoor|debug|staging|test/i.test(path)) {
      suspiciousPaths.push(path)
    }
  }
  if (suspiciousPaths.length) {
    findings.push({
      severity: 'low',
      title: 'robots.txt reveals sensitive-looking paths via Disallow',
      evidence: suspiciousPaths.join(', '),
      fix: 'robots.txt is publicly readable. Do not advertise admin/internal paths here. Enforce access control instead.',
    })
  }
  return {
    summary: `${parsed.lines.filter(Boolean).length} line(s)`,
    findings,
    parsed,
  }
}
