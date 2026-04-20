import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseJson } from '../src/parse/json.js'

test('parseJson: valid object', () => {
  const r = parseJson('{"a":1,"b":2}', { expectKeys: ['a', 'c'] })
  assert.equal(r.valid, true)
  assert.deepEqual(r.presentKeys, ['a'])
  assert.deepEqual(r.missingKeys, ['c'])
})

test('parseJson: invalid JSON returns valid=false', () => {
  const r = parseJson('{not json}')
  assert.equal(r.valid, false)
  assert.match(r.warnings[0], /invalid JSON/)
})

test('parseJson: empty body', () => {
  const r = parseJson('')
  assert.equal(r.valid, false)
  assert.equal(r.warnings[0], 'empty body')
})

test('parseJson: array top-level doesnt verify keys', () => {
  const r = parseJson('[1,2,3]', { expectKeys: ['a'] })
  assert.equal(r.valid, true)
  assert.ok(r.warnings.some((w) => w.includes('not an object')))
})
