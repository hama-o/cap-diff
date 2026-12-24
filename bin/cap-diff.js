#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { fetchPackageFiles } from '../src/fetcher.js';
import { analyzePackage } from '../src/analyzer.js';
import { diffProfiles, auditNewProfile } from '../src/differ.js';
import { loadLockfilePair, diffLockfiles } from '../src/lockfile.js';
import { formatReport, formatBatchReport } from '../src/reporter.js';

function printUsage() {
  console.log(`
cap-diff v0.4.0 - Local, zero-exec capability diff for npm package updates

Usage:
  cap-diff <pkg@oldVersion> <pkg@newVersion> [options]
  cap-diff --lockfile [oldLockfile newLockfile] [options]

Options:
  --lockfile            Audit all updated & newly added packages in package-lock.json
  --base <ref>          Git ref to compare lockfile against (default: HEAD)
  --file <path>         Path to lockfile (default: package-lock.json)
  --markdown            Print GitHub PR-ready Markdown report to stdout
  --sarif               Print SARIF 2.1.0 JSON to stdout
  --json                Print machine-readable JSON to stdout
  --markdown-out <file> Write Markdown report to file (can be combined with --sarif-out)
  --sarif-out <file>    Write SARIF 2.1.0 report to file
  --json-out <file>     Write JSON report to file
  --strict              Exit with code 1 on MEDIUM signals as well
  --allow-errors        Do not fail CI if a package fails to download (default: fail-closed)
  -h, --help            Show this help message
`.trim());
}

function getFlagValue(args, flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

async function auditUpdate(oldSpec, newSpec, strict) {
  const [oldPkg, newPkg] = await Promise.all([
    fetchPackageFiles(oldSpec),
    fetchPackageFiles(newSpec),
  ]);
  const oldProfile = analyzePackage(oldPkg.files, oldPkg.skippedFiles);
  const newProfile = analyzePackage(newPkg.files, newPkg.skippedFiles);
  const diff = diffProfiles(oldProfile, newProfile, { strict });
  return { oldSpec, newSpec, diff };
}

async function auditAdded(spec, strict) {
  const pkg = await fetchPackageFiles(spec);
  const profile = analyzePackage(pkg.files, pkg.skippedFiles);
  const diff = auditNewProfile(profile, { strict });
  return { oldSpec: null, newSpec: spec, diff };
}

async function runWithConcurrency(items, limit, worker) {
  let cursor = 0;
  async function next() {
    while (cursor < items.length) {
      const i = cursor++;
      await worker(items[i]);
    }
  }
  const workers = Array.from({ length: Math.min(limit, items.length) }, () => next());
  await Promise.all(workers);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printUsage();
    process.exit(0);
  }

  const json = args.includes('--json');
  const markdown = args.includes('--markdown');
  const sarif = args.includes('--sarif');
  const strict = args.includes('--strict');
  const allowErrors = args.includes('--allow-errors');
  const isLockfile = args.includes('--lockfile');

  const baseRef = getFlagValue(args, '--base', 'HEAD');
  const filePath = getFlagValue(args, '--file', 'package-lock.json');
  const markdownOut = getFlagValue(args, '--markdown-out');
  const sarifOut = getFlagValue(args, '--sarif-out');
  const jsonOut = getFlagValue(args, '--json-out');

  const flagsWithValues = new Set(['--base', '--file', '--markdown-out', '--sarif-out', '--json-out']);
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    if (flagsWithValues.has(args[i])) {
      i++;
      continue;
    }
    if (!args[i].startsWith('-')) positional.push(args[i]);
  }

  if (isLockfile) {
    const { oldJson, newJson } = loadLockfilePair({
      baseRef,
      filePath,
      oldFile: positional[0] || null,
      newFile: positional[1] || null,
    });

    const { updates, added } = diffLockfiles(oldJson, newJson);

    const tasks = [];
    const seen = new Set();
    for (const u of updates) {
      const k = `U:${u.oldSpec}->${u.newSpec}`;
      if (!seen.has(k)) {
        seen.add(k);
        tasks.push({ type: 'update', oldSpec: u.oldSpec, newSpec: u.newSpec });
      }
    }
    for (const a of added) {
      const k = `A:${a.spec}`;
      if (!seen.has(k)) {
        seen.add(k);
        tasks.push({ type: 'added', newSpec: a.spec });
      }
    }

    const results = [];
    const errors = [];

    await runWithConcurrency(tasks, 4, async (task) => {
      try {
        const res = task.type === 'update'
          ? await auditUpdate(task.oldSpec, task.newSpec, strict)
          : await auditAdded(task.newSpec, strict);
        results.push(res);
      } catch (err) {
        const specLabel = task.type === 'update' ? `${task.oldSpec} -> ${task.newSpec}` : `NEW ${task.newSpec}`;
        errors.push({ spec: specLabel, error: err.message });
      }
    });

    const hasRisk = results.some((r) => r.diff.exitCode === 1);
    const hasFailError = !allowErrors && errors.length > 0;
    const exitCode = hasFailError ? 2 : hasRisk ? 1 : 0;

    if (markdownOut) writeFileSync(markdownOut, formatBatchReport({ results, errors, exitCode, markdown: true }), 'utf8');
    if (sarifOut) writeFileSync(sarifOut, formatBatchReport({ results, errors, exitCode, sarif: true }), 'utf8');
    if (jsonOut) writeFileSync(jsonOut, formatBatchReport({ results, errors, exitCode, json: true }), 'utf8');

    console.log(formatBatchReport({ results, errors, exitCode, json, markdown, sarif }));
    process.exit(exitCode);
  }

  if (positional.length !== 2) {
    console.error('Error: Provide two package specs (<pkg@old> <pkg@new>) or use --lockfile');
    process.exit(2);
  }

  const { oldSpec, newSpec, diff } = await auditUpdate(positional[0], positional[1], strict);
  if (markdownOut) writeFileSync(markdownOut, formatReport({ oldSpec, newSpec, diff, markdown: true }), 'utf8');
  if (sarifOut) writeFileSync(sarifOut, formatReport({ oldSpec, newSpec, diff, sarif: true }), 'utf8');
  if (jsonOut) writeFileSync(jsonOut, formatReport({ oldSpec, newSpec, diff, json: true }), 'utf8');

  console.log(formatReport({ oldSpec, newSpec, diff, json, markdown, sarif }));
  process.exit(diff.exitCode);
}

main().catch((err) => {
  console.error(`cap-diff error: ${err.message}`);
  process.exit(2);
});