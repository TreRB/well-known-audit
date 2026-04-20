import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseText, validateSecurityTxt } from '../src/parse/text.js'

test('parseText: parses directives case-insensitively', () => {
  const p = parseText(
    [
      '# Comment one',
      'Contact: mailto:security@example.com',
      'Expires: 2099-01-01T00:00:00Z',
      'Encryption: https://example.com/pgp.txt',
      '',
      '# Another comment',
    ].join('\n'),
  )
  assert.deepEqual(p.directives.contact, ['mailto:security@example.com'])
  assert.deepEqual(p.directives.expires, ['2099-01-01T00:00:00Z'])
  assert.equal(p.comments.length, 2)
})

test('validateSecurityTxt: missing contact => high', () => {
  const p = parseText('Expires: 2099-01-01T00:00:00Z')
  const findings = validateSecurityTxt(p)
  assert.ok(findings.some((f) => f.title.includes('Contact')))
})

test('validateSecurityTxt: expired date => high', () => {
  const p = parseText(['Contact: mailto:a@b.c', 'Expires: 2000-01-01T00:00:00Z'].join('\n'))
  const findings = validateSecurityTxt(p)
  assert.ok(findings.some((f) => f.title.includes('past')))
})

test('validateSecurityTxt: future date with contact => no findings', () => {
  const p = parseText(['Contact: mailto:a@b.c', 'Expires: 2099-01-01T00:00:00Z'].join('\n'))
  const findings = validateSecurityTxt(p)
  assert.equal(findings.length, 0)
})

test('parseText: CRLF normalized', () => {
  const p = parseText('Contact: mailto:x@y.z\r\nExpires: 2099-01-01T00:00:00Z\r\n')
  assert.deepEqual(p.directives.contact, ['mailto:x@y.z'])
})
