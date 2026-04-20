import { test } from 'node:test'
import assert from 'node:assert/strict'
import { analyze } from '../src/checks/oversharing.js'

const mkEntry = (key, path) => ({
  path,
  parser: 'json',
  contentType: 'application/json',
  rfc: 'test',
  description: 'test',
  oversharingKey: key,
})

const mkProbe = (overrides = {}) => ({
  ok: true,
  status: 200,
  finalUrl: 'https://example.test' + (overrides.path || '/'),
  headers: {},
  body: overrides.body ?? '',
  redirectChain: [],
  error: null,
  ...overrides,
})

test('openid-configuration: weak HS256 => medium finding', () => {
  const entry = mkEntry('openid-configuration', '/.well-known/openid-configuration')
  const body = JSON.stringify({
    issuer: 'https://example.test',
    authorization_endpoint: 'https://example.test/authorize',
    token_endpoint: 'https://example.test/token',
    jwks_uri: 'https://example.test/.well-known/jwks.json',
    id_token_signing_alg_values_supported: ['RS256', 'HS256'],
  })
  const r = analyze(entry, mkProbe({ body }))
  assert.ok(r.findings.some((f) => /weak signing/i.test(f.title) && f.severity === 'medium'))
})

test('openid-configuration: missing issuer => medium finding', () => {
  const entry = mkEntry('openid-configuration', '/.well-known/openid-configuration')
  const body = JSON.stringify({
    authorization_endpoint: 'https://example.test/authorize',
    token_endpoint: 'https://example.test/token',
    jwks_uri: 'https://example.test/.well-known/jwks.json',
    id_token_signing_alg_values_supported: ['RS256'],
  })
  const r = analyze(entry, mkProbe({ body }))
  assert.ok(r.findings.some((f) => /missing required field: issuer/i.test(f.title)))
})

test('jwks: too many keys => low finding', () => {
  const entry = mkEntry('jwks', '/.well-known/jwks.json')
  const keys = []
  for (let i = 0; i < 12; i++) keys.push({ kty: 'RSA', kid: 'k' + i, alg: 'RS256' })
  const r = analyze(entry, mkProbe({ body: JSON.stringify({ keys }) }))
  assert.ok(r.findings.some((f) => /contains 12 keys/i.test(f.title)))
})

test('jwks: HS key in public jwks => medium', () => {
  const entry = mkEntry('jwks', '/.well-known/jwks.json')
  const body = JSON.stringify({ keys: [{ kty: 'oct', alg: 'HS256', kid: 'shared' }] })
  const r = analyze(entry, mkProbe({ body }))
  assert.ok(r.findings.some((f) => /weak alg.*HS256/i.test(f.title)))
})

test('aasa: flags unreleased bundle ids', () => {
  const entry = mkEntry('aasa', '/.well-known/apple-app-site-association')
  const body = JSON.stringify({
    applinks: {
      details: [{ appIDs: ['ABCD.com.example.app', 'ABCD.com.example.unreleased-feature'] }],
    },
  })
  const r = analyze(entry, mkProbe({ body }))
  assert.ok(r.findings.some((f) => /oversharing.*AASA/i.test(f.title)))
})

test('mta-sts: missing version => medium finding', () => {
  const entry = mkEntry('mta-sts', '/.well-known/mta-sts.txt')
  entry.parser = 'text'
  const r = analyze(entry, mkProbe({ body: 'mode: enforce\nmax_age: 86400\nmx: mx.example.com\n' }))
  assert.ok(r.findings.some((f) => /wrong version/i.test(f.title)))
})

test('security.txt: no Contact => high finding', () => {
  const entry = mkEntry('security.txt', '/.well-known/security.txt')
  entry.parser = 'text'
  const r = analyze(entry, mkProbe({ body: 'Expires: 2099-01-01T00:00:00Z\n' }))
  assert.ok(r.findings.some((f) => /missing Contact/i.test(f.title)))
})

test('acme-challenge: 200 on probed token => high', () => {
  const entry = mkEntry('acme-challenge', '/.well-known/acme-challenge/test')
  entry.parser = 'probe'
  const r = analyze(entry, mkProbe({ body: 'any response', status: 200 }))
  assert.ok(r.findings.some((f) => /ACME challenge/i.test(f.title)))
})

test('robots: sensitive path disclosed => low', () => {
  const entry = mkEntry('robots', '/robots.txt')
  entry.parser = 'text'
  const body = 'User-agent: *\nDisallow: /admin/\nDisallow: /internal-api/\nAllow: /\n'
  const r = analyze(entry, mkProbe({ body }))
  assert.ok(r.findings.some((f) => /sensitive-looking/i.test(f.title)))
})

test('webfinger: 200 without resource param => low', () => {
  const entry = mkEntry('webfinger', '/.well-known/webfinger')
  entry.parser = 'probe'
  const r = analyze(entry, mkProbe({ status: 200 }))
  assert.ok(r.findings.some((f) => /WebFinger returns 200/i.test(f.title)))
})
