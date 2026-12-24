const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function buildEvidence(cap, { isNewPackage, hasNetworkChange, hasHookChange }) {
  const evidence = [];
  evidence.push(
    isNewPackage
      ? 'Introduced by a newly added package in the dependency tree.'
      : 'Not present in the previous version.'
  );
  if (cap.occurrences > 1) {
    evidence.push(`Detected ${cap.occurrences} time(s) across ${cap.files.size} file(s).`);
  }
  if (hasNetworkChange && (cap.category === 'ENV_ACCESS' || cap.category === 'SENSITIVE_PATH')) {
    evidence.push('Correlated signal: network behavior also changed in this version.');
  }
  if (hasHookChange && cap.category !== 'LIFECYCLE_HOOK') {
    evidence.push('Correlated signal: install lifecycle script also changed in this version.');
  }
  return evidence;
}

function finalizeDiff({ isNewPackage, newHooks, newDependencies, rawCapabilities, unparsedFiles, strict }) {
  const hasNetworkChange = rawCapabilities.some((c) => c.category === 'NETWORK' || c.category === 'NETWORK_HOST');
  const hasHookChange = newHooks.length > 0;

  const newCapabilities = rawCapabilities
    .map((cap) => ({
      key: cap.key,
      category: cap.category,
      severity: cap.severity,
      title: cap.title,
      detail: cap.detail,
      why: cap.why,
      file: cap.file,
      line: cap.line,
      snippet: cap.snippet,
      occurrences: cap.occurrences,
      evidence: buildEvidence(cap, { isNewPackage, hasNetworkChange, hasHookChange }),
    }))
    .sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const h of newHooks) counts[h.severity] += 1;
  for (const d of newDependencies) counts[d.severity] += 1;
  for (const c of newCapabilities) counts[c.severity] = (counts[c.severity] || 0) + 1;

  const hasFailure = strict
    ? counts.CRITICAL + counts.HIGH + counts.MEDIUM > 0
    : counts.CRITICAL + counts.HIGH > 0;

  return {
    isNewPackage,
    newHooks,
    newDependencies,
    newCapabilities,
    unparsedFiles,
    counts,
    totalNew: newHooks.length + newDependencies.length + newCapabilities.length,
    exitCode: hasFailure ? 1 : 0,
  };
}

export function diffProfiles(oldProfile, newProfile, { strict = false } = {}) {
  const newHooks = [];
  const newDependencies = [];
  const rawCapabilities = [];

  for (const [hookName, newCmd] of newProfile.hooks.entries()) {
    const oldCmd = oldProfile.hooks.get(hookName);
    if (oldCmd === undefined) {
      newHooks.push({
        type: 'ADDED',
        severity: 'CRITICAL',
        hook: hookName,
        command: newCmd,
        why: 'Lifecycle hooks execute automatically during npm install without user interaction.',
      });
    } else if (oldCmd !== newCmd) {
      newHooks.push({
        type: 'MODIFIED',
        severity: 'CRITICAL',
        hook: hookName,
        oldCommand: oldCmd,
        command: newCmd,
        why: 'Modified install script alters commands executed automatically during npm install.',
      });
    }
  }

  const oldDeps = oldProfile.dependencies || new Map();
  const newDeps = newProfile.dependencies || new Map();
  for (const [depName, info] of newDeps.entries()) {
    if (!oldDeps.has(depName)) {
      newDependencies.push({
        name: depName,
        range: info.range,
        field: info.field,
        severity: 'MEDIUM',
        why: 'Newly injected runtime dependency expands the transitive attack surface.',
      });
    }
  }
  newDependencies.sort((a, b) => a.name.localeCompare(b.name));

  for (const [key, cap] of newProfile.capabilityMap.entries()) {
    if (!oldProfile.capabilityMap.has(key)) {
      rawCapabilities.push(cap);
    }
  }

  return finalizeDiff({
    isNewPackage: false,
    newHooks,
    newDependencies,
    rawCapabilities,
    unparsedFiles: newProfile.unparsedFiles || [],
    strict,
  });
}

export function auditNewProfile(newProfile, { strict = false } = {}) {
  const empty = {
    hooks: new Map(),
    dependencies: new Map(),
    capabilityMap: new Map(),
    unparsedFiles: [],
  };
  const result = diffProfiles(empty, newProfile, { strict });
  // For newly added packages, rebuild evidence with isNewPackage = true
  return finalizeDiff({
    isNewPackage: true,
    newHooks: result.newHooks,
    newDependencies: result.newDependencies,
    rawCapabilities: [...newProfile.capabilityMap.values()],
    unparsedFiles: newProfile.unparsedFiles || [],
    strict,
  });
}
