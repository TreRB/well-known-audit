// Thin wrapper over the Node 20 built-in fetch.
// - Adds per-request timeout via AbortController
// - Forces a User-Agent
// - Captures final URL after redirects (manual chain follow to bound depth)
// - Returns { ok, status, finalUrl, headers, body, redirectChain, error }

const DEFAULT_UA = 'valtik-well-known-audit/0.1.0'
const MAX_REDIRECTS = 5
const MAX_BODY_BYTES = 512 * 1024 // 512 KB cap per resource

export async function probe(url, { timeoutMs = 5000, userAgent = DEFAULT_UA } = {}) {
  const redirectChain = []
  let current = url
  let resp
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)

  try {
    for (let i = 0; i <= MAX_REDIRECTS; i++) {
      resp = await fetch(current, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'user-agent': userAgent,
          accept: '*/*',
        },
      })
      const loc = resp.headers.get('location')
      if (resp.status >= 300 && resp.status < 400 && loc) {
        const next = new URL(loc, current).toString()
        redirectChain.push({ from: current, to: next, status: resp.status })
        current = next
        if (i === MAX_REDIRECTS) {
          clearTimeout(timer)
          return {
            ok: false,
            status: resp.status,
            finalUrl: current,
            headers: headersToObj(resp.headers),
            body: '',
            redirectChain,
            error: 'too_many_redirects',
          }
        }
        continue
      }
      break
    }

    // Read bounded body.
    const reader = resp.body ? resp.body.getReader() : null
    const chunks = []
    let received = 0
    if (reader) {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        chunks.push(value)
        received += value.length
        if (received >= MAX_BODY_BYTES) {
          try {
            await reader.cancel()
          } catch {
            /* ignore */
          }
          break
        }
      }
    }
    clearTimeout(timer)
    const buf = Buffer.concat(chunks.map((c) => Buffer.from(c)))
    const body = buf.toString('utf8')
    return {
      ok: resp.ok,
      status: resp.status,
      finalUrl: current,
      headers: headersToObj(resp.headers),
      body,
      redirectChain,
      error: null,
      truncated: received >= MAX_BODY_BYTES,
    }
  } catch (err) {
    clearTimeout(timer)
    return {
      ok: false,
      status: 0,
      finalUrl: current,
      headers: {},
      body: '',
      redirectChain,
      error: err.name === 'AbortError' ? 'timeout' : err.code || err.message,
    }
  }
}

function headersToObj(h) {
  const out = {}
  for (const [k, v] of h.entries()) out[k.toLowerCase()] = v
  return out
}

export function normalizeOrigin(input) {
  let s = String(input || '').trim()
  if (!s) throw new Error('empty target')
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s
  const u = new URL(s)
  if (!u.hostname) throw new Error('invalid target')
  // strip path/query, keep scheme + host + port
  return `${u.protocol}//${u.host}`
}
