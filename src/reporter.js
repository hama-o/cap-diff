const useColor = !process.env.NO_COLOR && process.stdout.isTTY;

const c = {
  reset: useColor ? '\x1b[0m' : '',
  bold: useColor ? '\x1b[1m' : '',
  dim: useColor ? '\x1b[2m' : '',
  red: useColor ? '\x1b[31m' : '',
  green: useColor ? '\x1b[32m' : '',
  yellow: useColor ? '\x1b[33m' : '',
  cyan: useColor ? '\x1b[36m' : '',
  bgRed: useColor ? '\x1b[41m\x1b[37m' : '',
};

function badge(severity) {
  switch (severity) {
    case 'CRITICAL': return `${c.bgRed} CRITICAL ${c.reset}`;
    case 'HIGH':     return `${c.red}[HIGH]${c.reset}`;
    case 'MEDIUM':   return `${c.yellow}[MED]${c.reset}`;
    default:         return `${c.cyan}[LOW]${c.reset}`;
  }
}

function mdBadge(severity) {
  switch (severity) {
    case 'CRITICAL': return '🔴 **CRITICAL**';
    case 'HIGH':     return '🟠 **HIGH**';
    case 'MEDIUM':   return '🟡 **MED**';
    default:         return '🔵 **LOW**';
  }
}

function sarifLevel(severity) {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'error';
  if (severity === 'MEDIUM') return 'warning';
  return 'note';
}

export function formatSarif(results, errors = []) {
  const rulesMap = new Map();
  const sarifResults = [];

  const ensureRule = (id, shortText, helpText, severity) => {
    if (!rulesMap.has(id)) {
      rulesMap.set(id, {
        id,
        shortDescription: { text: shortText },
        help: { text: helpText },
        defaultConfiguration: { level: sarifLevel(severity) },
      });
    }
  };

  for (const r of results) {
    const label = r.oldSpec ? `${r.oldSpec} -> ${r.newSpec}` : `NEW ${r.newSpec}`;
    for (const h of r.diff.newHooks) {
      const ruleId = `cap-diff/LIFECYCLE_HOOK`;
      ensureRule(ruleId, 'New or modified npm lifecycle hook', h.why, h.severity);
      sarifResults.push({
        ruleId,
        level: sarifLevel(h.severity),
        message: { text: `[${label}] ${h.type} scripts.${h.hook}: "${h.command}". ${h.why}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: `${r.newSpec}/package.json` } } }],
      });
    }
    for (const d of r.diff.newDependencies || []) {
      const ruleId = `cap-diff/NEW_DEPENDENCY`;
      ensureRule(ruleId, 'Newly added runtime dependency', d.why, d.severity);
      sarifResults.push({
        ruleId,
        level: sarifLevel(d.severity),
        message: { text: `[${label}] Added ${d.field} "${d.name}@${d.range}". ${d.why}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: `${r.newSpec}/package.json` } } }],
      });
    }
    for (const cap of r.diff.newCapabilities) {
      const ruleId = `cap-diff/${cap.category}`;
      ensureRule(ruleId, cap.title || cap.category, cap.why || cap.detail, cap.severity);
      const region = cap.line ? { startLine: cap.line } : undefined;
      sarifResults.push({
        ruleId,
        level: sarifLevel(cap.severity),
        message: { text: `[${label}] ${cap.title}: ${cap.detail}. ${cap.why}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: `${r.newSpec}/${cap.file}` },
            ...(region ? { region } : {}),
          },
        }],
      });
    }
  }

  for (const err of errors) {
    const ruleId = 'cap-diff/AUDIT_ERROR';
    ensureRule(ruleId, 'Package audit failed', 'Failed to fetch or verify a package during audit.', 'HIGH');
    sarifResults.push({
      ruleId,
      level: 'error',
      message: { text: `Audit failed for ${err.spec}: ${err.error}` },
    });
  }

  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'cap-diff',
          version: '0.3.0',
          informationUri: 'https://github.com/hama-o/cap-diff',
          rules: [...rulesMap.values()],
        },
      },
      results: sarifResults,
    }],
  }, null, 2);
}

export function formatReport({ oldSpec, newSpec, diff, json = false, markdown = false, sarif = false }) {
  if (sarif) return formatSarif([{ oldSpec, newSpec, diff }]);
  if (json) return JSON.stringify({ oldSpec, newSpec, ...diff }, null, 2);
  if (markdown) return formatBatchMarkdown([{ oldSpec, newSpec, diff }], []);

  const headerTitle = oldSpec ? `${oldSpec} -> ${newSpec}` : `NEW PACKAGE: ${newSpec}`;
  const lines = [];
  lines.push(`${c.bold}cap-diff Security Report${c.reset}`);
  lines.push(`Target: ${c.bold}${headerTitle}${c.reset} (npm)`);
  lines.push('');

  const unparsed = diff.unparsedFiles || [];

  if (diff.totalNew === 0 && unparsed.length === 0) {
    lines.push(`${c.green}${c.bold}Clean:${c.reset} 0 new capabilities introduced.`);
    return lines.join('\n');
  }

  if (diff.totalNew === 0 && unparsed.length > 0) {
    lines.push(`${c.yellow}${c.bold}Incomplete Scan:${c.reset} 0 new capabilities found, but ${unparsed.length} file(s) could not be analyzed:`);
    for (const u of unparsed) lines.push(`  - ${u.file} (${u.reason})`);
    return lines.join('\n');
  }

  if (diff.newHooks.length > 0) {
    lines.push(`${c.bold}LIFECYCLE HOOKS${c.reset}`);
    for (const h of diff.newHooks) {
      lines.push(`  ${badge(h.severity)} ${h.type} scripts.${h.hook}: "${h.command}"`);
      if (h.oldCommand) lines.push(`    ${c.dim}Previous: "${h.oldCommand}"${c.reset}`);
      lines.push(`    ${c.dim}Why flagged:${c.reset} ${h.why}`);
    }
    lines.push('');
  }

  if (diff.newDependencies?.length > 0) {
    lines.push(`${c.bold}NEW DEPENDENCIES${c.reset}`);
    for (const d of diff.newDependencies) {
      lines.push(`  ${badge(d.severity)} + ${d.name}@${d.range} ${c.dim}(package.json -> ${d.field})${c.reset}`);
      lines.push(`    ${c.dim}Why flagged:${c.reset} ${d.why}`);
    }
    lines.push('');
  }

  if (diff.newCapabilities.length > 0) {
    lines.push(`${c.bold}NEW CAPABILITIES${c.reset}`);
    for (const cap of diff.newCapabilities) {
      const loc = cap.line ? `${cap.file}:${cap.line}` : cap.file;
      lines.push(`  ${badge(cap.severity)} ${c.bold}${cap.title}${c.reset} — ${cap.detail}`);
      lines.push(`    ${c.cyan}${loc}${c.reset}`);
      if (cap.snippet) lines.push(`    ${c.dim}> ${cap.snippet}${c.reset}`);
      lines.push(`    ${c.dim}Why flagged:${c.reset} ${cap.why}`);
      if (cap.evidence?.length) {
        lines.push(`    ${c.dim}Evidence:${c.reset} ${cap.evidence.join(' ')}`);
      }
      lines.push('');
    }
  }

  if (unparsed.length > 0) {
    lines.push(`${c.yellow}Coverage Warning:${c.reset} ${unparsed.length} file(s) were skipped or unparsed (${unparsed.map((u) => u.file).join(', ')}).`);
    lines.push('');
  }

  const verdictColor = diff.exitCode === 0 ? c.yellow : c.red;
  lines.push(
    `${verdictColor}${c.bold}Verdict:${c.reset} ${diff.totalNew} new capability signal(s) ` +
    `(CRITICAL: ${diff.counts.CRITICAL}, HIGH: ${diff.counts.HIGH}, MED: ${diff.counts.MEDIUM}, LOW: ${diff.counts.LOW}). ` +
    `Exit code: ${diff.exitCode}`
  );
  lines.push(`${c.dim}Note: Static analysis indicator, not proof of malicious behavior.${c.reset}`);

  return lines.join('\n');
}

function formatBatchMarkdown(results, errors) {
  const flagged = results.filter((r) => r.diff.totalNew > 0 || (r.diff.unparsedFiles?.length > 0));
  const cleanCount = results.length - flagged.length;
  const lines = [];

  lines.push('### `cap-diff` Dependency Capability Report');
  lines.push('');

  if (results.length === 0 && errors.length === 0) {
    lines.push('✅ No dependency changes detected.');
    return lines.join('\n');
  }

  if (flagged.length === 0 && errors.length === 0) {
    lines.push(`✅ **All ${cleanCount} audited package(s) are clean** — 0 new capabilities introduced.`);
  } else {
    lines.push(`⚠️ **${flagged.length} of ${results.length} audited package(s)** require attention (${cleanCount} clean${errors.length ? `, ${errors.length} failed` : ''}).`);
    lines.push('');

    if (flagged.length > 0) {
      lines.push('| Package Change | CRITICAL | HIGH | MED | Status |');
      lines.push('| :--- | :---: | :---: | :---: | :--- |');

      for (const r of flagged) {
        const label = r.oldSpec ? `\`${r.oldSpec}\` → \`${r.newSpec}\`` : `**NEW** \`${r.newSpec}\``;
        const status = r.diff.exitCode === 1 ? '❌ Review Required' : '⚠️ Notice';
        lines.push(`| ${label} | ${r.diff.counts.CRITICAL} | ${r.diff.counts.HIGH} | ${r.diff.counts.MEDIUM} | ${status} |`);
      }

      lines.push('');
      for (const r of flagged) {
        const title = r.oldSpec ? `${r.oldSpec} → ${r.newSpec}` : `NEW ${r.newSpec}`;
        lines.push('<details>');
        lines.push(`<summary><strong>${title}</strong> (${r.diff.totalNew} new signal(s))</summary>`);
        lines.push('');
        for (const h of r.diff.newHooks) {
          lines.push(`- ${mdBadge(h.severity)} **${h.type} HOOK** \`scripts.${h.hook}\`: \`${h.command}\` — ${h.why}`);
        }
        for (const d of r.diff.newDependencies || []) {
          lines.push(`- ${mdBadge(d.severity)} **NEW DEPENDENCY**: \`${d.name}@${d.range}\` (\`${d.field}\`)`);
        }
        for (const cap of r.diff.newCapabilities) {
          const loc = cap.line ? `${cap.file}:${cap.line}` : cap.file;
          const snip = cap.snippet ? ` — \`${cap.snippet.replace(/`/g, "'")}\`` : '';
          lines.push(`- ${mdBadge(cap.severity)} **${cap.title}**: \`${cap.detail}\` (\`${loc}\`)${snip}`);
        }
        if (r.diff.unparsedFiles?.length) {
          lines.push(`- ⚠️ **Coverage warning**: ${r.diff.unparsedFiles.length} file(s) skipped/unparsed.`);
        }
        lines.push('');
        lines.push('</details>');
        lines.push('');
      }
    }
  }

  if (errors.length > 0) {
    lines.push('');
    lines.push(`> ❌ **Audit errors (${errors.length}) — failing closed:** ` + errors.map((e) => `\`${e.spec}\` (${e.error})`).join(', '));
  }

  lines.push('');
  lines.push('_Static analysis indicator, not proof of malicious behavior._');
  return lines.join('\n');
}

export function formatBatchReport({ results, errors = [], exitCode = 0, json = false, markdown = false, sarif = false }) {
  if (sarif) return formatSarif(results, errors);
  if (json) return JSON.stringify({ exitCode, audited: results.length, results, errors }, null, 2);
  if (markdown) return formatBatchMarkdown(results, errors);

  const lines = [];
  lines.push(`${c.bold}cap-diff --lockfile:${c.reset} audited ${results.length} package change(s)`);
  lines.push('');

  const flagged = results.filter((r) => r.diff.totalNew > 0 || (r.diff.unparsedFiles?.length > 0));
  const cleanCount = results.length - flagged.length;

  if (results.length === 0 && errors.length === 0) {
    lines.push(`${c.green}No updated or newly added packages found in lockfile diff.${c.reset}`);
    return lines.join('\n');
  }

  if (flagged.length === 0 && errors.length === 0) {
    lines.push(`${c.green}${c.bold}All Clean:${c.reset} ${cleanCount} audited package(s), 0 new capabilities introduced.`);
  } else {
    for (const r of flagged) {
      lines.push(formatReport({ oldSpec: r.oldSpec, newSpec: r.newSpec, diff: r.diff }));
      lines.push(`${c.dim}${'─'.repeat(60)}${c.reset}`);
    }
    if (errors.length > 0) {
      lines.push(`${c.red}${c.bold}AUDIT ERRORS (${errors.length}):${c.reset}`);
      for (const e of errors) lines.push(`  - ${e.spec}: ${e.error}`);
      lines.push('');
    }
    lines.push(
      `${c.bold}Summary:${c.reset} ${flagged.length} flagged, ${cleanCount} clean` +
      (errors.length ? `, ${errors.length} failed` : '') +
      `. Exit code: ${exitCode}`
    );
  }

  return lines.join('\n');
}
