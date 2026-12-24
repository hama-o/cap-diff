import assert from 'node:assert/strict';
import { fetchPackageFiles } from '../src/fetcher.js';
import { analyzePackage } from '../src/analyzer.js';
import { diffProfiles } from '../src/differ.js';

const CASES = [
  { oldSpec: 'chalk@5.3.0', newSpec: 'chalk@5.4.0', expectExit: 0, label: 'chalk benign minor bump' },
  { oldSpec: 'ms@2.1.2', newSpec: 'ms@2.1.3', expectExit: 0, label: 'ms benign patch bump' },
  { oldSpec: 'axios@1.6.0', newSpec: 'axios@1.7.0', expectExit: 1, expectCategory: 'NETWORK', label: 'axios new fetch() adapter' },
];

console.log('Running reproducible live npm benchmark...\n');
for (const c of CASES) {
  const [oldPkg, newPkg] = await Promise.all([
    fetchPackageFiles(c.oldSpec),
    fetchPackageFiles(c.newSpec),
  ]);
  const diff = diffProfiles(
    analyzePackage(oldPkg.files, oldPkg.skippedFiles),
    analyzePackage(newPkg.files, newPkg.skippedFiles)
  );
  assert.equal(diff.exitCode, c.expectExit, `Unexpected exitCode for ${c.label}`);
  if (c.expectCategory) {
    assert.ok(diff.newCapabilities.some((cap) => cap.category === c.expectCategory), `Missing ${c.expectCategory} in ${c.label}`);
  }
  console.log(`PASS: ${c.label} (${c.oldSpec} -> ${c.newSpec}) | exit=${diff.exitCode} | signals=${diff.totalNew}`);
}
console.log('\nAll live benchmark cases passed.');