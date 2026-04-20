// Report rendering: pretty table + JSON.

import chalk from 'chalk'
import Table from 'cli-table3'

const SEV_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }

const SEV_COLOR = {
  info: (s) => chalk.gray(s),
  low: (s) => chalk.blue(s),
  medium: (s) => chalk.yellow(s),
  high: (s) => chalk.red(s),
  critical: (s) => chalk.bgRed.white(s),
}

export function renderHuman(summary) {
  const lines = []
  lines.push('')
  lines.push(chalk.bold.cyan('WELL-KNOWN AUDIT') + `  target: ${chalk.white(summary.target)}`)
  lines.push('')

  lines.push(
    `  Probed ${chalk.bold(summary.totals.probed)} resources — ${chalk.green(
      summary.totals.present,
    )} present, ${chalk.gray(summary.totals.absent)} absent` +
      (summary.totals.errored ? `, ${chalk.red(summary.totals.errored)} errored` : ''),
  )
  lines.push('')

  const present = summary.results.filter((r) => r.state === 'present')
  const absent = summary.results.filter((r) => r.state === 'absent')
  const errored = summary.results.filter((r) => r.state === 'error')

  if (present.length) {
    lines.push(chalk.bold(`  Present (${present.length}):`))
    for (const r of present) {
      const marker = r.findings?.length
        ? chalk.yellow('⚠')
        : chalk.green('✓')
      const pathPad = r.entry.path.padEnd(48, ' ')
      lines.push(`    ${marker} ${pathPad} ${chalk.gray(r.analysis.summary || '')}`)
    }
    lines.push('')
  }

  const recommendedMissing = absent.filter((r) => r.entry.recommended)
  if (recommendedMissing.length) {
    lines.push(chalk.bold(`  Absent but recommended (${recommendedMissing.length}):`))
    for (const r of recommendedMissing) {
      const pathPad = r.entry.path.padEnd(48, ' ')
      lines.push(`    ${chalk.gray('·')} ${pathPad} ${chalk.gray(r.entry.description || '')}`)
    }
    lines.push('')
  }

  if (errored.length) {
    lines.push(chalk.bold(`  Errored (${errored.length}):`))
    for (const r of errored) {
      const pathPad = r.entry.path.padEnd(48, ' ')
      lines.push(`    ${chalk.red('!')} ${pathPad} ${chalk.red(r.error || 'error')}`)
    }
    lines.push('')
  }

  const allFindings = []
  for (const r of summary.results) {
    for (const f of r.findings || []) {
      allFindings.push({ ...f, resource: r.entry.path })
    }
  }
  for (const f of summary.chainFindings || []) allFindings.push(f)
  // Sort high -> low
  allFindings.sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0))

  if (allFindings.length) {
    lines.push(chalk.bold(`  Findings (${allFindings.length}):`))
    for (const f of allFindings) {
      const label = SEV_COLOR[f.severity]
        ? SEV_COLOR[f.severity](`[${f.severity.toUpperCase()}]`.padEnd(10, ' '))
        : `[${f.severity}]`
      lines.push(`    ${label} ${chalk.bold(f.title)}`)
      if (f.resource) lines.push(`               ${chalk.gray(f.resource)}`)
      if (f.evidence) lines.push(`               Evidence: ${chalk.gray(f.evidence)}`)
      if (f.fix) lines.push(`               Fix: ${chalk.gray(f.fix)}`)
      lines.push('')
    }
  } else {
    lines.push(chalk.green('  No findings.'))
    lines.push('')
  }

  return lines.join('\n')
}

export function renderJson(summary) {
  return JSON.stringify(summary, null, 2)
}

export function severityAtLeast(level, found) {
  return (SEV_ORDER[found] ?? -1) >= (SEV_ORDER[level] ?? 0)
}

// Unused so far, kept for future --detail mode.
export function _renderTable(rows) {
  const t = new Table({
    head: ['Resource', 'State', 'Summary', 'Findings'],
    style: { head: ['cyan'] },
    colWidths: [48, 10, 40, 10],
    wordWrap: true,
  })
  for (const r of rows) {
    t.push([r.entry.path, r.state, r.analysis?.summary || '', String(r.findings?.length || 0)])
  }
  return t.toString()
}
