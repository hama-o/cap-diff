import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

export function extractLockfilePackages(lockJson) {
  // Map<installPath, { name, version }>
  const pkgMap = new Map();

  // lockfileVersion 2 & 3 (preserves exact dependency tree paths)
  if (lockJson?.packages && typeof lockJson.packages === 'object') {
    for (const [pkgPath, info] of Object.entries(lockJson.packages)) {
      if (!pkgPath || info?.link || !info?.version) continue;
      const marker = 'node_modules/';
      const idx = pkgPath.lastIndexOf(marker);
      if (idx === -1) continue;

      const name = info.name || pkgPath.slice(idx + marker.length);
      if (!name) continue;

      pkgMap.set(pkgPath, { name, version: info.version });
    }
    return pkgMap;
  }

  // Fallback for lockfileVersion 1
  if (lockJson?.dependencies && typeof lockJson.dependencies === 'object') {
    const walkDeps = (deps, prefix = '') => {
      for (const [name, info] of Object.entries(deps)) {
        const pathKey = `${prefix}node_modules/${name}`;
        if (info?.version) {
          pkgMap.set(pathKey, { name, version: info.version });
        }
        if (info?.dependencies) walkDeps(info.dependencies, `${pathKey}/`);
      }
    };
    walkDeps(lockJson.dependencies);
  }

  return pkgMap;
}

export function diffLockfiles(oldJson, newJson) {
  const oldPkgs = extractLockfilePackages(oldJson);
  const newPkgs = extractLockfilePackages(newJson);

  const updates = [];
  const added = [];

  for (const [pkgPath, newInfo] of newPkgs.entries()) {
    const oldInfo = oldPkgs.get(pkgPath);
    if (!oldInfo) {
      added.push({
        path: pkgPath,
        name: newInfo.name,
        version: newInfo.version,
        spec: `${newInfo.name}@${newInfo.version}`,
      });
    } else if (oldInfo.name === newInfo.name && oldInfo.version !== newInfo.version) {
      updates.push({
        path: pkgPath,
        name: newInfo.name,
        oldVersion: oldInfo.version,
        newVersion: newInfo.version,
        oldSpec: `${oldInfo.name}@${oldInfo.version}`,
        newSpec: `${newInfo.name}@${newInfo.version}`,
      });
    }
  }

  updates.sort((a, b) => a.path.localeCompare(b.path));
  added.sort((a, b) => a.path.localeCompare(b.path));
  return { updates, added };
}

export function loadLockfilePair({ baseRef = 'HEAD', filePath = 'package-lock.json', oldFile = null, newFile = null } = {}) {
  if (oldFile && newFile) {
    return {
      oldJson: JSON.parse(readFileSync(oldFile, 'utf8').replace(/^\uFEFF/, '')),
      newJson: JSON.parse(readFileSync(newFile, 'utf8').replace(/^\uFEFF/, '')),
    };
  }

  const gitPath = filePath.replace(/\\/g, '/');
  let oldRaw;
  try {
    oldRaw = execFileSync('git', ['show', `${baseRef}:${gitPath}`], {
      encoding: 'utf8',
      maxBuffer: 50 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    throw new Error(`Could not read "${gitPath}" from git ref "${baseRef}". Pass two lockfile paths or run inside a git repository.`);
  }

  const newRaw = readFileSync(filePath, 'utf8');
  return {
    oldJson: JSON.parse(oldRaw.replace(/^\uFEFF/, '')),
    newJson: JSON.parse(newRaw.replace(/^\uFEFF/, '')),
  };
}
