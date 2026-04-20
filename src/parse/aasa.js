// Apple App Site Association parser.
//
// AASA documents come in two shapes:
//   1. Plain JSON (modern) — served at /.well-known/apple-app-site-association
//   2. Signed PKCS#7 / CMS (rare, legacy) — we detect, don't validate signature
//
// We extract app identifiers from both old-style (applinks.apps, applinks.details[].appID)
// and new-style (applinks.details[].appIDs[]).

export function parseAasa(body) {
  const result = {
    valid: false,
    signed: false,
    parsed: null,
    appIDs: [], // deduped list of "TEAMID.bundle.id" strings
    warnings: [],
  }

  const text = (body || '').trim()
  if (!text) {
    result.warnings.push('empty body')
    return result
  }

  // Detect PKCS#7: starts with 0x30 (ASN.1 SEQUENCE) and is not JSON-looking.
  if (!text.startsWith('{') && !text.startsWith('[')) {
    result.signed = true
    result.warnings.push('AASA appears to be signed / non-JSON — signature not validated')
    return result
  }

  try {
    result.parsed = JSON.parse(text)
    result.valid = true
  } catch (err) {
    result.warnings.push('invalid JSON: ' + err.message)
    return result
  }

  const appids = new Set()
  const applinks = result.parsed?.applinks
  if (applinks && typeof applinks === 'object') {
    // Old-style: applinks.apps (should be empty array per Apple docs, but sometimes has values)
    if (Array.isArray(applinks.apps)) {
      for (const a of applinks.apps) if (typeof a === 'string') appids.add(a)
    }
    if (Array.isArray(applinks.details)) {
      for (const d of applinks.details) {
        if (!d || typeof d !== 'object') continue
        // New style
        if (Array.isArray(d.appIDs)) {
          for (const a of d.appIDs) if (typeof a === 'string') appids.add(a)
        }
        // Old style
        if (typeof d.appID === 'string') appids.add(d.appID)
      }
    }
  }
  // activitycontinuation (Handoff) can also list apps
  const act = result.parsed?.activitycontinuation
  if (act && Array.isArray(act.apps)) {
    for (const a of act.apps) if (typeof a === 'string') appids.add(a)
  }
  // webcredentials
  const wc = result.parsed?.webcredentials
  if (wc && Array.isArray(wc.apps)) {
    for (const a of wc.apps) if (typeof a === 'string') appids.add(a)
  }

  result.appIDs = [...appids]
  return result
}

// Heuristic: which bundle IDs look "internal" / unreleased?
// This is the Apple pattern that leaked unreleased product names.
export function flagSuspiciousBundleIds(appIDs) {
  const patterns = [
    /\binternal\b/i,
    /\bdev\b/i,
    /\btest\b/i,
    /\bstaging\b/i,
    /\bqa\b/i,
    /\bdebug\b/i,
    /\bbeta\b/i,
    /\bunreleased\b/i,
    /\bprototype\b/i,
    /\bexperimental\b/i,
    /\bsandbox\b/i,
    /\balpha\b/i,
  ]
  const hits = []
  for (const id of appIDs) {
    for (const p of patterns) {
      if (p.test(id)) {
        hits.push({ id, matched: p.source })
        break
      }
    }
  }
  return hits
}
