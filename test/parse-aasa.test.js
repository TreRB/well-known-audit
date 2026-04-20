import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseAasa, flagSuspiciousBundleIds } from '../src/parse/aasa.js'

test('parseAasa: modern appIDs shape', () => {
  const body = JSON.stringify({
    applinks: {
      details: [
        { appIDs: ['ABCD.com.example.app', 'ABCD.com.example.internal-dev'], paths: ['*'] },
        { appID: 'ABCD.com.example.oldstyle', paths: ['*'] },
      ],
    },
  })
  const r = parseAasa(body)
  assert.equal(r.valid, true)
  assert.deepEqual(r.appIDs.sort(), [
    'ABCD.com.example.app',
    'ABCD.com.example.internal-dev',
    'ABCD.com.example.oldstyle',
  ].sort())
})

test('parseAasa: signed AASA (non-JSON)', () => {
  const body = '\x30\x82\x01abcd binary data'
  const r = parseAasa(body)
  assert.equal(r.valid, false)
  assert.equal(r.signed, true)
})

test('parseAasa: invalid JSON', () => {
  const r = parseAasa('{broken')
  assert.equal(r.valid, false)
  assert.equal(r.signed, false)
})

test('flagSuspiciousBundleIds: detects internal / unreleased', () => {
  const hits = flagSuspiciousBundleIds([
    'ABCD.com.example.app',
    'ABCD.com.example.unreleased-thing',
    'ABCD.com.example.internal-dev',
  ])
  const ids = hits.map((h) => h.id).sort()
  assert.deepEqual(ids, ['ABCD.com.example.internal-dev', 'ABCD.com.example.unreleased-thing'])
})

test('parseAasa: webcredentials + activitycontinuation appended', () => {
  const body = JSON.stringify({
    applinks: { details: [] },
    webcredentials: { apps: ['ABCD.com.example.wc'] },
    activitycontinuation: { apps: ['ABCD.com.example.ac'] },
  })
  const r = parseAasa(body)
  assert.ok(r.appIDs.includes('ABCD.com.example.wc'))
  assert.ok(r.appIDs.includes('ABCD.com.example.ac'))
})
