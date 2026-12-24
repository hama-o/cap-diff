import { createGunzip } from 'node:zlib';
import { Readable } from 'node:stream';
import { createHash, timingSafeEqual } from 'node:crypto';
import tar from 'tar-stream';

const LIMITS = {
  MAX_COMPRESSED_BYTES: 25 * 1024 * 1024,   // 25 MB
  MAX_UNCOMPRESSED_BYTES: 60 * 1024 * 1024, // 60 MB
  MAX_SINGLE_FILE_BYTES: 5 * 1024 * 1024,   // 5 MB
  MAX_FILES: 3000,
  TIMEOUT_MS: 15000,
  MAX_REDIRECTS: 3,
};

const SUPPORTED_HASHES = new Set(['sha512', 'sha384', 'sha256', 'sha1']);

function isTrustedHost(hostname) {
  const host = hostname.toLowerCase();
  return host === 'registry.npmjs.org' || host.endsWith('.npmjs.org');
}

async function safeFetch(url, headers = {}) {
  let current = url;
  for (let i = 0; i <= LIMITS.MAX_REDIRECTS; i++) {
    const parsed = new URL(current);
    if (parsed.protocol !== 'https:' || !isTrustedHost(parsed.hostname)) {
      throw new Error(`Blocked untrusted redirect or host: ${parsed.hostname}`);
    }

    const res = await fetch(current, {
      redirect: 'manual',
      signal: AbortSignal.timeout(LIMITS.TIMEOUT_MS),
      headers: { 'User-Agent': 'cap-diff/0.3.0', ...headers },
    });

    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      current = new URL(res.headers.get('location'), current).toString();
      continue;
    }
    return res;
  }
  throw new Error(`Too many redirects while fetching ${url}`);
}

export function verifyIntegrity(buffer, integrityHeader) {
  if (!integrityHeader || typeof integrityHeader !== 'string') return;
  const entries = integrityHeader.trim().split(/\s+/);

  for (const entry of entries) {
    const dash = entry.indexOf('-');
    if (dash <= 0) continue;
    const algo = entry.slice(0, dash).toLowerCase();
    const expectedB64 = entry.slice(dash + 1);
    if (!SUPPORTED_HASHES.has(algo)) continue;

    const actual = createHash(algo).update(buffer).digest();
    const expected = Buffer.from(expectedB64, 'base64');

    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
      throw new Error(`Integrity check failed (${algo} mismatch): tarball may be tampered or corrupted`);
    }
    return;
  }
}

export function parsePackageSpec(spec) {
  const trimmed = spec.trim();
  const atIndex = trimmed.lastIndexOf('@');
  if (atIndex <= 0 || atIndex === trimmed.length - 1) {
    throw new Error(`Invalid package spec "${spec}". Expected format: name@version`);
  }
  return {
    name: trimmed.slice(0, atIndex),
    version: trimmed.slice(atIndex + 1),
  };
}

function sanitizeTarPath(rawPath) {
  const normalized = rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (normalized.startsWith('/') || normalized.split('/').includes('..')) {
    throw new Error(`Security violation: Zip-Slip path detected in tarball ("${rawPath}")`);
  }
  return normalized.startsWith('package/') ? normalized.slice('package/'.length) : normalized;
}

async function readBoundedStream(webBody, maxBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of Readable.fromWeb(webBody)) {
    total += chunk.length;
    if (total > maxBytes) {
      throw new Error(`Compressed tarball exceeded size limit (${maxBytes} bytes)`);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

export async function fetchPackageFiles(spec) {
  const { name, version } = parsePackageSpec(spec);
  const metaUrl = `https://registry.npmjs.org/${name}/${encodeURIComponent(version)}`;

  const metaRes = await safeFetch(metaUrl, { Accept: 'application/json' });
  if (!metaRes.ok) {
    throw new Error(`Failed to fetch metadata for ${name}@${version} (HTTP ${metaRes.status})`);
  }

  const meta = await metaRes.json();
  const tarballUrl = meta?.dist?.tarball;
  const integrity = meta?.dist?.integrity || (meta?.dist?.shasum ? `sha1-${Buffer.from(meta.dist.shasum, 'hex').toString('base64')}` : null);

  if (!tarballUrl) {
    throw new Error(`Missing tarball URL for ${name}@${version}`);
  }

  const tarRes = await safeFetch(tarballUrl);
  if (!tarRes.ok || !tarRes.body) {
    throw new Error(`Failed to download tarball for ${name}@${version} (HTTP ${tarRes.status})`);
  }

  const compressedBuf = await readBoundedStream(tarRes.body, LIMITS.MAX_COMPRESSED_BYTES);
  verifyIntegrity(compressedBuf, integrity);

  const files = new Map();
  const skippedFiles = [];
  let totalUncompressed = 0;
  let fileCount = 0;

  await new Promise((resolve, reject) => {
    const extract = tar.extract();
    const gunzip = createGunzip();
    const srcStream = Readable.from(compressedBuf);

    const fail = (err) => {
      srcStream.destroy();
      gunzip.destroy();
      extract.destroy();
      reject(err);
    };

    extract.on('entry', (header, stream, next) => {
      if (header.type !== 'file') {
        stream.resume();
        return next();
      }

      fileCount += 1;
      if (fileCount > LIMITS.MAX_FILES) {
        return fail(new Error(`Tarball exceeds max file count (${LIMITS.MAX_FILES})`));
      }

      let relPath;
      try {
        relPath = sanitizeTarPath(header.name);
      } catch (err) {
        return fail(err);
      }

      const tooLarge = header.size > LIMITS.MAX_SINGLE_FILE_BYTES;
      const chunks = [];
      let fileBytes = 0;

      stream.on('data', (chunk) => {
        fileBytes += chunk.length;
        totalUncompressed += chunk.length;
        if (totalUncompressed > LIMITS.MAX_UNCOMPRESSED_BYTES) {
          return fail(new Error('Tarball bomb protection triggered: uncompressed size limit exceeded'));
        }
        if (!tooLarge && fileBytes <= LIMITS.MAX_SINGLE_FILE_BYTES) {
          chunks.push(chunk);
        }
      });

      stream.on('end', () => {
        if (tooLarge || fileBytes > LIMITS.MAX_SINGLE_FILE_BYTES) {
          skippedFiles.push({ file: relPath, reason: `exceeded ${LIMITS.MAX_SINGLE_FILE_BYTES} bytes limit` });
        } else {
          files.set(relPath, Buffer.concat(chunks, fileBytes));
        }
        next();
      });

      stream.on('error', fail);
    });

    extract.on('finish', resolve);
    extract.on('error', fail);
    gunzip.on('error', fail);
    srcStream.on('error', fail);

    srcStream.pipe(gunzip).pipe(extract);
  });

  return { name, version, files, skippedFiles };
}
