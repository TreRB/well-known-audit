// JSON parser with optional "schema lite" hints — we don't ship a full validator,
// we just record which expected keys are present + collect oddities.

export function parseJson(body, { expectKeys = [] } = {}) {
  const result = {
    parsed: null,
    valid: false,
    warnings: [],
    missingKeys: [],
    presentKeys: [],
  }

  const text = (body || '').trim()
  if (!text) {
    result.warnings.push('empty body')
    return result
  }

  try {
    result.parsed = JSON.parse(text)
    result.valid = true
  } catch (err) {
    result.warnings.push('invalid JSON: ' + err.message)
    return result
  }

  if (result.parsed && typeof result.parsed === 'object' && !Array.isArray(result.parsed)) {
    for (const k of expectKeys) {
      if (k in result.parsed) result.presentKeys.push(k)
      else result.missingKeys.push(k)
    }
  } else if (expectKeys.length) {
    result.warnings.push('top-level JSON was not an object, cannot verify schema keys')
  }

  return result
}
