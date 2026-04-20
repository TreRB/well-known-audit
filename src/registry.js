// Embedded registry of standardized /.well-known/ resources.
// Per IANA Well-Known URI registry + RFC 8615.
//
// Each entry describes:
//   path:            URL path relative to origin (must begin with `/`)
//   parser:          'json' | 'text' | 'aasa' | 'xml' | 'probe'
//   contentType:     expected content type substring (informational)
//   rfc:             reference document
//   description:     human-readable purpose
//   recommended:     if true, absent => info-level finding ("consider adding")
//   extended:        if true, only probed with --extended
//   oversharingKey:  key used to look up per-resource oversharing heuristics
//                    in src/checks/oversharing.js

export const REGISTRY = [
  {
    path: '/.well-known/security.txt',
    parser: 'text',
    contentType: 'text/plain',
    rfc: 'RFC 9116',
    description: 'Vulnerability disclosure contact + policy.',
    recommended: true,
    oversharingKey: 'security.txt',
  },
  {
    path: '/.well-known/change-password',
    parser: 'probe',
    contentType: '*',
    rfc: 'W3C change-password URL',
    description: 'Well-known redirect to password change form.',
    recommended: true,
    oversharingKey: 'change-password',
  },
  {
    path: '/.well-known/openid-configuration',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'OpenID Connect Discovery 1.0',
    description: 'OpenID Provider metadata.',
    recommended: false,
    oversharingKey: 'openid-configuration',
  },
  {
    path: '/.well-known/oauth-authorization-server',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'RFC 8414',
    description: 'OAuth 2.0 Authorization Server Metadata.',
    recommended: false,
    oversharingKey: 'oauth-authorization-server',
  },
  {
    path: '/.well-known/jwks.json',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'RFC 7517',
    description: 'JSON Web Key Set. Public keys used to verify issued tokens.',
    recommended: false,
    oversharingKey: 'jwks',
  },
  {
    path: '/.well-known/mta-sts.txt',
    parser: 'text',
    contentType: 'text/plain',
    rfc: 'RFC 8461',
    description: 'SMTP MTA Strict Transport Security policy.',
    recommended: true,
    oversharingKey: 'mta-sts',
  },
  {
    path: '/.well-known/assetlinks.json',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'Android Digital Asset Links',
    description: 'Android App Links verification.',
    recommended: false,
    oversharingKey: 'assetlinks',
  },
  {
    path: '/.well-known/apple-app-site-association',
    parser: 'aasa',
    contentType: 'application/json',
    rfc: 'Apple Universal Links',
    description: 'Apple App Site Association — links iOS apps to web domain.',
    recommended: false,
    oversharingKey: 'aasa',
  },
  {
    path: '/.well-known/matrix/server',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'Matrix Spec',
    description: 'Matrix federation server discovery.',
    recommended: false,
    oversharingKey: 'matrix-server',
  },
  {
    path: '/.well-known/matrix/client',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'Matrix Spec',
    description: 'Matrix client discovery.',
    recommended: false,
    oversharingKey: 'matrix-client',
  },
  {
    path: '/.well-known/webfinger',
    parser: 'probe',
    contentType: 'application/jrd+json',
    rfc: 'RFC 7033',
    description: 'WebFinger — user/account discovery. Usually needs ?resource= param.',
    recommended: false,
    oversharingKey: 'webfinger',
  },
  {
    path: '/.well-known/dnt-policy.txt',
    parser: 'text',
    contentType: 'text/plain',
    rfc: 'EFF DNT Policy',
    description: 'Do Not Track policy compliance declaration.',
    recommended: false,
    oversharingKey: 'dnt-policy',
  },
  {
    path: '/.well-known/gpc.json',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'W3C Global Privacy Control',
    description: 'Global Privacy Control support declaration.',
    recommended: false,
    oversharingKey: 'gpc',
  },
  {
    path: '/.well-known/nodeinfo',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'NodeInfo Protocol',
    description: 'Fediverse node info discovery document.',
    recommended: false,
    oversharingKey: 'nodeinfo',
  },
  {
    path: '/.well-known/host-meta',
    parser: 'xml',
    contentType: 'application/xrd+xml',
    rfc: 'RFC 6415',
    description: 'Web host metadata (XML / XRD).',
    recommended: false,
    oversharingKey: 'host-meta',
  },
  {
    path: '/.well-known/host-meta.json',
    parser: 'json',
    contentType: 'application/json',
    rfc: 'RFC 6415',
    description: 'Web host metadata (JSON variant).',
    recommended: false,
    oversharingKey: 'host-meta',
  },
  {
    path: '/.well-known/brand-indicators-for-message-identification',
    parser: 'text',
    contentType: 'text/plain',
    rfc: 'BIMI (draft)',
    description: 'BIMI — brand logo declaration for email clients.',
    recommended: true,
    oversharingKey: 'bimi',
  },
  {
    path: '/.well-known/traffic-advice',
    parser: 'json',
    contentType: 'application/trafficadvice+json',
    rfc: 'Chrome Private Prefetch Proxy',
    description: 'Chrome prefetch traffic-advice declaration.',
    recommended: false,
    oversharingKey: 'traffic-advice',
  },
  {
    path: '/.well-known/acme-challenge/test-probe-valtik',
    parser: 'probe',
    contentType: 'text/plain',
    rfc: 'RFC 8555',
    description: 'ACME HTTP-01 challenge probe. Expected: 404.',
    recommended: false,
    oversharingKey: 'acme-challenge',
  },
  {
    path: '/.well-known/pki-validation/test-probe-valtik',
    parser: 'probe',
    contentType: 'text/plain',
    rfc: 'CAB Forum BR',
    description: 'CA domain validation probe. Expected: 404.',
    recommended: false,
    oversharingKey: 'pki-validation',
  },
  {
    path: '/.well-known/ai.txt',
    parser: 'text',
    contentType: 'text/plain',
    rfc: 'ai.txt (2024+)',
    description: 'AI crawler opt-out declaration.',
    recommended: true,
    oversharingKey: 'ai.txt',
  },
  {
    path: '/security.well-known',
    parser: 'text',
    contentType: '*',
    rfc: 'legacy',
    description: 'Legacy variant of security.txt location. Should not exist.',
    recommended: false,
    oversharingKey: 'security.well-known',
  },

  // --- extended / companion files (only with --extended) ---
  {
    path: '/robots.txt',
    parser: 'text',
    contentType: 'text/plain',
    rfc: 'robots.txt',
    description: 'Crawler directives.',
    recommended: false,
    extended: true,
    oversharingKey: 'robots',
  },
  {
    path: '/humans.txt',
    parser: 'text',
    contentType: 'text/plain',
    rfc: 'humanstxt.org',
    description: 'Human-readable site authorship / credits.',
    recommended: false,
    extended: true,
    oversharingKey: 'humans',
  },
  {
    path: '/sitemap.xml',
    parser: 'xml',
    contentType: 'application/xml',
    rfc: 'sitemaps.org',
    description: 'Site map.',
    recommended: false,
    extended: true,
    oversharingKey: 'sitemap',
  },
]

export function getResources({ extended = false, filter = null } = {}) {
  let list = REGISTRY
  if (!extended) list = list.filter((r) => !r.extended)
  if (filter && filter.length) {
    const set = new Set(filter.map((f) => f.trim()))
    list = list.filter((r) => {
      // allow matching by path, by basename, or by oversharingKey
      const base = r.path.split('/').pop()
      return set.has(r.path) || set.has(base) || set.has(r.oversharingKey)
    })
  }
  return list
}
