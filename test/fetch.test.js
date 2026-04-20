import { test } from 'node:test'
import assert from 'node:assert/strict'
import { normalizeOrigin } from '../src/fetch.js'

test('normalizeOrigin: adds https:// if missing', () => {
  assert.equal(normalizeOrigin('example.com'), 'https://example.com')
  assert.equal(normalizeOrigin('http://example.com'), 'http://example.com')
  assert.equal(normalizeOrigin('HTTPS://Example.com'), 'https://example.com')
})

test('normalizeOrigin: strips path/query, keeps port', () => {
  assert.equal(normalizeOrigin('example.com:8443/foo?bar=1'), 'https://example.com:8443')
})

test('normalizeOrigin: empty input throws', () => {
  assert.throws(() => normalizeOrigin(''))
  assert.throws(() => normalizeOrigin('   '))
})
