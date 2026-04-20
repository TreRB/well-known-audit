// Plain-text parser. For RFC 9116 security.txt and similar key:value formats.
// Extracts directives (case-insensitive keys), comments, and non-directive lines.

export function parseText(body) {
  const result = {
    lines: [],
    directives: {}, // key -> [values]
    comments: [],
    warnings: [],
    raw: body || '',
  }
  const text = (body || '').replace(/\r\n/g, '\n')
  if (!text.trim()) {
    result.warnings.push('empty body')
    return result
  }

  const lines = text.split('\n')
  for (const raw of lines) {
    const line = raw.trim()
    result.lines.push(line)
    if (!line) continue
    if (line.startsWith('#')) {
      result.comments.push(line.slice(1).trim())
      continue
    }
    const idx = line.indexOf(':')
    if (idx < 1) continue
    const key = line.slice(0, idx).trim().toLowerCase()
    const value = line.slice(idx + 1).trim()
    if (!result.directives[key]) result.directives[key] = []
    result.directives[key].push(value)
  }
  return result
}

// Convenience: validate RFC 9116 security.txt minimums
export function validateSecurityTxt(parsed) {
  const findings = []
  const d = parsed.directives || {}

  if (!d.contact || d.contact.length === 0) {
    findings.push({
      severity: 'high',
      title: 'security.txt missing Contact directive',
      fix: 'Add at least one Contact: mailto: or https: URI per RFC 9116 §2.5.3',
    })
  }

  if (!d.expires || d.expires.length === 0) {
    findings.push({
      severity: 'medium',
      title: 'security.txt missing Expires directive',
      fix: 'Add Expires: <ISO8601 date> per RFC 9116 §2.5.5 (required since 2022).',
    })
  } else {
    // Parse the first expires and check if it's in the past / within 30 days
    const exp = new Date(d.expires[0])
    if (Number.isNaN(exp.getTime())) {
      findings.push({
        severity: 'medium',
        title: 'security.txt Expires directive is not a valid ISO-8601 date',
        evidence: d.expires[0],
        fix: 'Use a valid RFC 3339/ISO 8601 timestamp (e.g., 2027-01-01T00:00:00Z).',
      })
    } else {
      const now = Date.now()
      const diffDays = (exp.getTime() - now) / (1000 * 60 * 60 * 24)
      if (diffDays < 0) {
        findings.push({
          severity: 'high',
          title: 'security.txt Expires date is in the past',
          evidence: d.expires[0],
          fix: 'Rotate Expires and re-sign. Expired security.txt is non-compliant.',
        })
      } else if (diffDays < 30) {
        findings.push({
          severity: 'low',
          title: 'security.txt expires in < 30 days',
          evidence: d.expires[0],
          fix: 'Rotate soon. Expired security.txt is non-compliant.',
        })
      }
    }
  }

  return findings
}
