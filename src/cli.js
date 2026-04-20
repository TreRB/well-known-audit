#!/usr/bin/env node
// valtik-well-known-audit
// Enumerate and audit every standardized /.well-known/ resource on a domain.

import { probe, normalizeOrigin } from './fetch.js'
import { getResources } from './registry.js'
import { analyze } from './checks/oversharing.js'
import { chainOidc } from './chain/oidc.js'
import { renderHuman, renderJson, severityAtLeast } from './report.js'

const VERSION = '0.1.0'
const DEFAULT_UA = `valtik-well-known-audit/${VERSION}`

function parseArgs(argv) {
  const opts = {
    resources: null,
    extended: false,
    json: false,
    failOn: null,
    chainOidc: false,
    timeoutMs: 5000,
    userAgent: DEFAULT_UA,
    help: false,
    rateDelayMs: 1000, // 1 req/sec default per target
  }
  const positional = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    switch (a) {
      case '--help':
      case '-h':
        opts.help = true
        break
      case '--extended':
        opts.extended = true
        break
      case '--json':
        opts.json = true
        break
      case '--chain-oidc':
        opts.chainOidc = true
        break
      case '--resources':
        opts.resources = String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean)
        break
      case '--fail-on':
        opts.failOn = String(argv[++i] || '').toLowerCase()
        break
      case '--timeout':
        opts.timeoutMs = Math.max(1, Number(argv[++i] || 5)) * 1000
        break
      case '--user-agent':
        opts.userAgent = String(argv[++i] || DEFAULT_UA)
        break
      case '--rate-delay':
        opts.rateDelayMs = Math.max(0, Number(argv[++i] || 1000))
        break
      case '--version':
      case '-v':
        console.log(VERSION)
        process.exit(0)
        break
      default:
        if (a.startsWith('--')) {
          console.error(`unknown option: ${a}`)
          process.exit(2)
        }
        positional.push(a)
    }
  }
  return { opts, positional }
}

function printHelp() {
  console.log(`valtik-well-known-audit ${VERSION}

Usage: valtik-well-known-audit <domain> [options]

Enumerate and audit every standardized /.well-known/ resource
on a target domain. Scores compliance + surface-area exposure.

Arguments:
  domain           Target domain (e.g., example.com). https:// added if missing.

Options:
  --resources <list>   Comma-separated resources to probe (default: all)
  --extended           Also probe non-well-known companion files (robots.txt, humans.txt, etc.)
  --json               Machine-readable output
  --fail-on <level>    Exit non-zero on severity >= (info|low|medium|high|critical)
  --chain-oidc         If openid-configuration is found, chain-fetch JWKS + key alg overlap check
  --timeout <s>        Per-request timeout (default: 5)
  --rate-delay <ms>    Delay between requests (default: 1000)
  --user-agent <ua>    Default: ${DEFAULT_UA}
  --version            Print version and exit
  --help               Show help

Examples:
  valtik-well-known-audit example.com
  valtik-well-known-audit example.com --json | jq '.findings'
  valtik-well-known-audit example.com --chain-oidc --fail-on high
`)
}

async function sleep(ms) {
  if (ms <= 0) return
  return new Promise((r) => setTimeout(r, ms))
}

async function main() {
  const { opts, positional } = parseArgs(process.argv.slice(2))
  if (opts.help || positional.length === 0) {
    printHelp()
    process.exit(opts.help ? 0 : 2)
  }

  let origin
  try {
    origin = normalizeOrigin(positional[0])
  } catch (err) {
    console.error('invalid target:', err.message)
    process.exit(2)
  }

  const resources = getResources({ extended: opts.extended, filter: opts.resources })

  const results = []
  let oidcParsed = null

  for (let i = 0; i < resources.length; i++) {
    const entry = resources[i]
    const url = origin + entry.path
    if (i > 0) await sleep(opts.rateDelayMs)

    const probeResult = await probe(url, {
      timeoutMs: opts.timeoutMs,
      userAgent: opts.userAgent,
    })

    let state = 'absent'
    let analysis = { summary: '', findings: [], parsed: null }
    let error = null

    if (probeResult.error) {
      state = 'error'
      error = probeResult.error
    } else if (probeResult.status >= 200 && probeResult.status < 300 && (probeResult.body || probeResult.body === '')) {
      state = 'present'
      analysis = analyze(entry, probeResult)
    } else if (probeResult.status >= 300 && probeResult.status < 400) {
      // For change-password we treat 3xx as "present" (it's the expected behavior).
      if (entry.oversharingKey === 'change-password') {
        state = 'present'
        analysis = analyze(entry, probeResult)
      } else {
        state = 'absent'
      }
    } else if (probeResult.status === 404 || probeResult.status === 410) {
      state = 'absent'
    } else if (probeResult.status === 401 || probeResult.status === 403) {
      // treat as "present but restricted"
      state = 'error'
      error = `HTTP ${probeResult.status}`
    } else if (probeResult.status === 0) {
      state = 'error'
      error = probeResult.error || 'network error'
    } else {
      state = 'error'
      error = `HTTP ${probeResult.status}`
    }

    // Synthesize "recommended but absent" finding
    const findings = [...(analysis.findings || [])]
    if (state === 'absent' && entry.recommended) {
      findings.push({
        severity: 'info',
        title: `${entry.path} not served (recommended)`,
        fix: entry.description,
      })
    }

    if (entry.oversharingKey === 'openid-configuration' && analysis.parsed) {
      oidcParsed = analysis.parsed
    }

    results.push({
      entry,
      url,
      state,
      status: probeResult.status,
      finalUrl: probeResult.finalUrl,
      redirectChain: probeResult.redirectChain,
      error,
      analysis,
      findings,
    })
  }

  let chainFindings = []
  let chainData = null
  if (opts.chainOidc && oidcParsed) {
    chainData = await chainOidc({
      oidcConfig: oidcParsed,
      timeoutMs: opts.timeoutMs,
      userAgent: opts.userAgent,
    })
    chainFindings = chainData.findings.map((f) => ({ ...f, resource: chainData.jwksUrl || '(jwks chain)' }))
  }

  const totals = {
    probed: results.length,
    present: results.filter((r) => r.state === 'present').length,
    absent: results.filter((r) => r.state === 'absent').length,
    errored: results.filter((r) => r.state === 'error').length,
  }

  const allFindings = []
  for (const r of results) for (const f of r.findings) allFindings.push({ ...f, resource: r.entry.path })
  for (const f of chainFindings) allFindings.push(f)

  const summary = {
    tool: 'valtik-well-known-audit',
    version: VERSION,
    target: origin,
    totals,
    results,
    chain: chainData,
    chainFindings,
    findings: allFindings,
  }

  if (opts.json) {
    console.log(renderJson(summary))
  } else {
    console.log(renderHuman(summary))
  }

  // Determine exit code
  let exit = 0
  if (opts.failOn) {
    for (const f of allFindings) {
      if (severityAtLeast(opts.failOn, f.severity)) {
        exit = 1
        break
      }
    }
  }
  process.exit(exit)
}

main().catch((err) => {
  console.error('fatal:', err && err.stack ? err.stack : err)
  process.exit(2)
})
