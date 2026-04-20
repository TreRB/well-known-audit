import { test } from 'node:test'
import assert from 'node:assert/strict'
import { getResources, REGISTRY } from '../src/registry.js'

test('registry: has at least 20 core resources', () => {
  const core = REGISTRY.filter((r) => !r.extended)
  assert.ok(core.length >= 20, `expected 20+ core, got ${core.length}`)
})

test('registry: every entry has required fields', () => {
  for (const r of REGISTRY) {
    assert.ok(r.path?.startsWith('/'), `bad path: ${r.path}`)
    assert.ok(r.parser, `missing parser: ${r.path}`)
    assert.ok(r.rfc, `missing rfc: ${r.path}`)
    assert.ok(r.oversharingKey, `missing oversharingKey: ${r.path}`)
    assert.ok(r.description, `missing description: ${r.path}`)
  }
})

test('getResources: default excludes extended', () => {
  const r = getResources({})
  assert.ok(!r.some((e) => e.extended))
})

test('getResources: extended=true includes them', () => {
  const r = getResources({ extended: true })
  assert.ok(r.some((e) => e.path === '/robots.txt'))
})

test('getResources: filter by basename matches', () => {
  const r = getResources({ filter: ['security.txt'] })
  assert.equal(r.length, 1)
  assert.equal(r[0].path, '/.well-known/security.txt')
})
