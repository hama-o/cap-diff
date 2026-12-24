import * as acorn from 'acorn';
import * as walk from 'acorn-walk';

const LIFECYCLE_HOOKS = new Set([
  'preinstall', 'install', 'postinstall', 'prepare',
  'prepublish', 'prepack', 'preuninstall', 'postuninstall',
]);

const BINARY_EXTENSIONS = /\.(node|wasm|exe|dll|so|dylib|sh|ps1|bat|cmd)$/i;
const JS_EXTENSIONS = /\.(js|mjs|cjs)$/i;

const BENIGN_ENV_VARS = new Set([
  'NODE_ENV', 'DEBUG', 'NO_COLOR', 'FORCE_COLOR', 'CI', 'TERM', 'COLORTERM',
  'TZ', 'LANG', 'LC_ALL', 'PORT', 'HOST', 'BROWSER', 'NODE_DEBUG',
  'npm_lifecycle_event', 'npm_package_version', 'npm_package_name',
]);

const SENSITIVE_ENV_PATTERN = /(TOKEN|SECRET|KEY|PASS|PWD|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE|NPM_|AWS_|GH_|GITHUB_|GITLAB_|STRIPE_|OPENAI_|ANTHROPIC_|GEMINI_|DATABASE_URL|MONGO|REDIS)/i;

const MODULE_CAPABILITIES = {
  child_process: { category: 'SHELL_EXEC', severity: 'CRITICAL', title: 'Shell / process execution', label: 'import child_process', why: 'Allows spawning arbitrary OS commands during install or runtime.' },
  worker_threads: { category: 'SHELL_EXEC', severity: 'HIGH', title: 'Worker thread execution', label: 'import worker_threads', why: 'Introduces background thread execution capability.' },
  cluster: { category: 'SHELL_EXEC', severity: 'MEDIUM', title: 'Process clustering', label: 'import cluster', why: 'Allows forking additional Node.js worker processes.' },
  vm: { category: 'DYNAMIC_EXEC', severity: 'HIGH', title: 'Dynamic VM code execution', label: 'import vm', why: 'Allows compiling and executing arbitrary JavaScript strings at runtime.' },
  http: { category: 'NETWORK', severity: 'HIGH', title: 'Outbound HTTP network access', label: 'import http', why: 'Introduces direct HTTP networking capability.' },
  https: { category: 'NETWORK', severity: 'HIGH', title: 'Outbound HTTPS network access', label: 'import https', why: 'Introduces direct HTTPS networking capability.' },
  http2: { category: 'NETWORK', severity: 'HIGH', title: 'Outbound HTTP/2 network access', label: 'import http2', why: 'Introduces HTTP/2 networking capability.' },
  net: { category: 'NETWORK', severity: 'HIGH', title: 'Raw TCP socket access', label: 'import net', why: 'Allows opening raw TCP sockets to external hosts.' },
  tls: { category: 'NETWORK', severity: 'HIGH', title: 'Raw TLS socket access', label: 'import tls', why: 'Allows opening raw TLS connections to external hosts.' },
  dgram: { category: 'NETWORK', severity: 'HIGH', title: 'UDP datagram access', label: 'import dgram', why: 'Allows sending raw UDP packets.' },
  dns: { category: 'NETWORK', severity: 'HIGH', title: 'DNS resolution / exfiltration channel', label: 'import dns', why: 'Allows custom DNS queries, commonly abused for covert data exfiltration.' },
  fs: { category: 'FILESYSTEM', severity: 'MEDIUM', title: 'Filesystem access', label: 'import fs', why: 'Introduces direct local filesystem read/write capability.' },
  'fs/promises': { category: 'FILESYSTEM', severity: 'MEDIUM', title: 'Async filesystem access', label: 'import fs/promises', why: 'Introduces async local filesystem read/write capability.' },
};

const SENSITIVE_PATHS = [
  /\.ssh[\\/]?/i, /\.aws[\\/]?/i, /\.npmrc/i, /\.env(\.|$)/i,
  /\/etc\/passwd/i, /id_rsa|id_ed25519/i,
];

const IGNORED_URL_HOSTS = new Set([
  'github.com', 'www.github.com', 'npmjs.org', 'www.npmjs.org',
  'registry.npmjs.org', 'opensource.org', 'spdx.org', 'nodejs.org',
  'developer.mozilla.org', 'localhost', '127.0.0.1',
]);

const NETWORK_SINK_METHODS = new Set(['request', 'get', 'post', 'put', 'connect', 'send', 'lookup', 'resolve', 'resolveTxt']);

function resolveStaticString(node) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('');
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = resolveStaticString(node.left);
    const right = resolveStaticString(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

function classifyEnvVar(envKey) {
  if (BENIGN_ENV_VARS.has(envKey)) {
    return {
      severity: 'LOW',
      title: 'Standard environment flag read',
      why: `Reads common runtime flag "${envKey}". Usually benign, shown for completeness.`,
    };
  }
  if (SENSITIVE_ENV_PATTERN.test(envKey)) {
    return {
      severity: 'HIGH',
      title: 'Sensitive environment variable access',
      why: `Reads credential/secret-like environment variable "${envKey}" which was not accessed in the previous version.`,
    };
  }
  return {
    severity: 'MEDIUM',
    title: 'New environment variable access',
    why: `Reads environment variable "${envKey}" which was not accessed in the previous version.`,
  };
}

function isProcessEnvNode(node) {
  return (
    node?.type === 'MemberExpression' &&
    node.object?.type === 'Identifier' &&
    node.object.name === 'process' &&
    ((!node.computed && node.property?.name === 'env') ||
      (node.computed && resolveStaticString(node.property) === 'env'))
  );
}

function extractEnvSource(node) {
  if (!node) return null;
  if (isProcessEnvNode(node)) return 'process.env';
  if (node.type === 'MemberExpression' && isProcessEnvNode(node.object)) {
    const key = node.computed ? resolveStaticString(node.property) : node.property?.name;
    return key ? `process.env.${key}` : 'process.env[<dynamic>]';
  }
  return null;
}

function findTaintedSourceInSubtree(node, taintedVars) {
  if (!node) return null;
  let found = null;
  walk.simple(node, {
    Identifier(idNode) {
      if (!found && taintedVars.has(idNode.name)) {
        found = taintedVars.get(idNode.name);
      }
    },
    MemberExpression(memNode) {
      if (!found) {
        const direct = extractEnvSource(memNode);
        if (direct && !direct.startsWith('process.env.NODE_ENV') && !direct.startsWith('process.env.DEBUG')) {
          found = direct;
        }
      }
    },
  });
  return found;
}

function shannonEntropy(str) {
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function parseAST(code) {
  const opts = { ecmaVersion: 'latest', locations: true, allowHashBang: true };
  try {
    return acorn.parse(code, { ...opts, sourceType: 'module' });
  } catch {
    try {
      return acorn.parse(code, { ...opts, sourceType: 'script' });
    } catch {
      return null;
    }
  }
}

function normalizeModuleName(raw) {
  return raw.startsWith('node:') ? raw.slice(5) : raw;
}

function getLineSnippet(lines, lineNum) {
  if (!lineNum || lineNum < 1 || lineNum > lines.length) return null;
  const trimmed = lines[lineNum - 1].trim();
  return trimmed.length > 140 ? `${trimmed.slice(0, 137)}...` : trimmed;
}

export function analyzePackage(files, skippedFiles = []) {
  const hooks = new Map();
  const dependencies = new Map();
  const capabilityMap = new Map();
  const unparsedFiles = [...skippedFiles];

  const record = ({ category, severity, title, detail, why, file, line = null, snippet = null }) => {
    const key = `${category}|${detail}`;
    const existing = capabilityMap.get(key);
    if (!existing) {
      capabilityMap.set(key, {
        key, category, severity, title, detail, why, file, line, snippet,
        occurrences: 1,
        files: new Set([file]),
      });
    } else {
      existing.occurrences += 1;
      existing.files.add(file);
    }
  };

  // 1. Inspect package.json
  const pkgBuf = files.get('package.json');
  if (pkgBuf) {
    try {
      const pkgJson = JSON.parse(pkgBuf.toString('utf8').replace(/^\uFEFF/, ''));
      const scripts = pkgJson?.scripts || {};
      for (const [hookName, cmd] of Object.entries(scripts)) {
        if (LIFECYCLE_HOOKS.has(hookName) && typeof cmd === 'string') {
          hooks.set(hookName, cmd);
        }
      }
      for (const field of ['dependencies', 'optionalDependencies']) {
        const deps = pkgJson?.[field];
        if (deps && typeof deps === 'object') {
          for (const [depName, range] of Object.entries(deps)) {
            if (typeof range === 'string') {
              dependencies.set(depName, { range, field });
            }
          }
        }
      }
    } catch {
      unparsedFiles.push({ file: 'package.json', reason: 'malformed JSON' });
    }
  }

  // 2. Inspect source & artifact files
  for (const [filePath, buf] of files.entries()) {
    if (BINARY_EXTENSIONS.test(filePath)) {
      record({
        category: 'NATIVE_BINARY',
        severity: 'HIGH',
        title: 'New binary or shell script artifact',
        detail: `binary/script artifact (${filePath})`,
        why: 'Compiled binaries or shell scripts bypass JavaScript AST inspection and can execute native code.',
        file: filePath,
      });
      continue;
    }

    if (!JS_EXTENSIONS.test(filePath)) continue;

    const code = buf.toString('utf8');
    const ast = parseAST(code);
    if (!ast) {
      unparsedFiles.push({ file: filePath, reason: 'AST parse failed (unsupported syntax or corrupted JS)' });
      continue;
    }

    const lines = code.split(/\r?\n/);

    // Pass 1: Collect intra-file taint sources (variables holding env secrets or sensitive data)
    const taintedVars = new Map();
    const recordEnvKey = (envKey, line, snippet) => {
      const info = classifyEnvVar(envKey);
      record({
        category: 'ENV_ACCESS',
        severity: info.severity,
        title: info.title,
        detail: `process.env.${envKey}`,
        why: info.why,
        file: filePath,
        line,
        snippet,
      });
    };

    walk.simple(ast, {
      VariableDeclarator(node) {
        const line = node.loc?.start?.line;
        const snippet = getLineSnippet(lines, line);

        // Destructuring: const { NPM_TOKEN, NODE_ENV } = process.env
        if (node.id?.type === 'ObjectPattern' && isProcessEnvNode(node.init)) {
          for (const prop of node.id.properties) {
            if (prop.type === 'Property') {
              const keyName = prop.key?.name || resolveStaticString(prop.key);
              const localName = prop.value?.type === 'Identifier' ? prop.value.name : keyName;
              if (keyName) {
                recordEnvKey(keyName, line, snippet);
                if (!BENIGN_ENV_VARS.has(keyName) && localName) {
                  taintedVars.set(localName, `process.env.${keyName}`);
                }
              }
            }
          }
          return;
        }

        // Direct assignment: const token = process.env.NPM_TOKEN
        if (node.id?.type === 'Identifier' && node.init) {
          const direct = extractEnvSource(node.init);
          if (direct) {
            const keyName = direct.startsWith('process.env.') ? direct.slice('process.env.'.length) : null;
            if (!keyName || !BENIGN_ENV_VARS.has(keyName)) {
              taintedVars.set(node.id.name, direct);
            }
          } else {
            const nested = findTaintedSourceInSubtree(node.init, taintedVars);
            if (nested) taintedVars.set(node.id.name, nested);
          }
        }
      },

      AssignmentExpression(node) {
        if (node.left?.type === 'Identifier' && node.right) {
          const direct = extractEnvSource(node.right);
          if (direct) {
            taintedVars.set(node.left.name, direct);
          } else {
            const nested = findTaintedSourceInSubtree(node.right, taintedVars);
            if (nested) taintedVars.set(node.left.name, nested);
          }
        }
      },
    });

    const recordModule = (modName, line) => {
      const cap = MODULE_CAPABILITIES[normalizeModuleName(modName)];
      if (cap) {
        record({
          category: cap.category,
          severity: cap.severity,
          title: cap.title,
          detail: cap.label,
          why: cap.why,
          file: filePath,
          line,
          snippet: getLineSnippet(lines, line),
        });
      }
    };

    const checkExfilSink = (sinkName, argNodes, line, snippet) => {
      for (const arg of argNodes) {
        const source = findTaintedSourceInSubtree(arg, taintedVars);
        if (source) {
          record({
            category: 'EXFILTRATION_FLOW',
            severity: 'CRITICAL',
            title: 'Environment data flows to outbound network sink',
            detail: `${source} -> ${sinkName}()`,
            why: `Data originating from ${source} is passed into ${sinkName}(), a strong indicator of potential credential exfiltration.`,
            file: filePath,
            line,
            snippet,
          });
          break;
        }
      }
    };

    // Pass 2: Full capability & sink analysis
    walk.ancestor(ast, {
      ImportDeclaration(node) {
        if (typeof node.source?.value === 'string') {
          recordModule(node.source.value, node.loc?.start?.line);
        }
      },

      ImportExpression(node) {
        const line = node.loc?.start?.line;
        const mod = resolveStaticString(node.source);
        if (mod) {
          recordModule(mod, line);
        } else {
          record({
            category: 'DYNAMIC_REQUIRE',
            severity: 'HIGH',
            title: 'Dynamic module import',
            detail: 'dynamic import() expression',
            why: 'Dynamic module paths can conceal imports of sensitive Node built-ins.',
            file: filePath, line, snippet: getLineSnippet(lines, line),
          });
        }
      },

      CallExpression(node) {
        const line = node.loc?.start?.line;
        const snippet = getLineSnippet(lines, line);

        if (node.callee.type === 'Identifier' && node.callee.name === 'require') {
          const mod = resolveStaticString(node.arguments[0]);
          if (mod) {
            recordModule(mod, line);
          } else if (node.arguments.length > 0) {
            record({
              category: 'DYNAMIC_REQUIRE',
              severity: 'HIGH',
              title: 'Dynamic require() call',
              detail: 'dynamic require() expression',
              why: 'Non-static require() calls can hide loading of child_process, fs, or network modules.',
              file: filePath, line, snippet,
            });
          }
        }

        if (node.callee.type === 'Identifier' && node.callee.name === 'eval') {
          record({
            category: 'DYNAMIC_EXEC',
            severity: 'CRITICAL',
            title: 'Dynamic eval() execution',
            detail: 'eval() call',
            why: 'Executes arbitrary dynamically constructed code at runtime.',
            file: filePath, line, snippet,
          });
        }

        if (node.callee.type === 'Identifier' && node.callee.name === 'fetch') {
          const targetUrl = resolveStaticString(node.arguments[0]);
          const detail = targetUrl ? `fetch("${targetUrl.slice(0, 80)}")` : 'fetch() outbound request';
          record({
            category: 'NETWORK',
            severity: 'HIGH',
            title: 'Outbound fetch() request',
            detail,
            why: 'Introduces an outbound HTTP/HTTPS request using the global fetch API.',
            file: filePath, line, snippet,
          });
          checkExfilSink('fetch', node.arguments, line, snippet);
        }

        // Network method sinks (e.g., https.request, http.get, ws.send, dns.resolveTxt)
        if (
          node.callee.type === 'MemberExpression' &&
          !node.callee.computed &&
          NETWORK_SINK_METHODS.has(node.callee.property?.name)
        ) {
          const objName = node.callee.object?.name || 'network';
          checkExfilSink(`${objName}.${node.callee.property.name}`, node.arguments, line, snippet);
        }

        if (
          node.callee.type === 'MemberExpression' &&
          node.callee.object?.name === 'Buffer' &&
          node.callee.property?.name === 'from'
        ) {
          const payload = resolveStaticString(node.arguments[0]);
          const encoding = resolveStaticString(node.arguments[1]);
          if (payload && payload.length >= 40 && (encoding === 'base64' || encoding === 'hex')) {
            record({
              category: 'OBFUSCATION',
              severity: 'MEDIUM',
              title: 'Encoded payload decoding',
              detail: `Buffer.from(..., "${encoding}") decoded payload`,
              why: 'Decoding long base64/hex strings at runtime is a common technique to hide URLs or payloads.',
              file: filePath, line, snippet,
            });
          }
        }
      },

      NewExpression(node) {
        const line = node.loc?.start?.line;
        const snippet = getLineSnippet(lines, line);
        if (node.callee.type === 'Identifier' && node.callee.name === 'Function') {
          record({
            category: 'DYNAMIC_EXEC',
            severity: 'CRITICAL',
            title: 'Dynamic Function constructor',
            detail: 'new Function() constructor',
            why: 'Compiles and runs arbitrary code strings, equivalent to eval().',
            file: filePath, line, snippet,
          });
        }
        if (node.callee.type === 'Identifier' && node.callee.name === 'WebSocket') {
          record({
            category: 'NETWORK',
            severity: 'HIGH',
            title: 'WebSocket connection',
            detail: 'new WebSocket() connection',
            why: 'Opens a persistent bidirectional network channel.',
            file: filePath, line, snippet,
          });
          checkExfilSink('WebSocket', node.arguments, line, snippet);
        }
      },

      MemberExpression(node, ancestors) {
        const line = node.loc?.start?.line;
        const snippet = getLineSnippet(lines, line);
        const parent = ancestors[ancestors.length - 2];

        // Case A: process.env.KEY or process.env[dynamic]
        if (isProcessEnvNode(node.object)) {
          const envKey = node.computed ? resolveStaticString(node.property) : node.property?.name;
          if (envKey) {
            recordEnvKey(envKey, line, snippet);
          } else {
            record({
              category: 'ENV_ACCESS',
              severity: 'HIGH',
              title: 'Dynamic environment variable access',
              detail: 'process.env[<dynamic>]',
              why: 'Dynamically indexes process.env, which can read arbitrary secrets without naming them statically.',
              file: filePath, line, snippet,
            });
          }
          return;
        }

        // Case B: Full process.env object (skip if part of process.env.KEY or already handled destructuring)
        if (isProcessEnvNode(node)) {
          const isPropertyObj = parent?.type === 'MemberExpression' && parent.object === node;
          const isDestructured = parent?.type === 'VariableDeclarator' && parent.id?.type === 'ObjectPattern';
          if (!isPropertyObj && !isDestructured) {
            record({
              category: 'ENV_ACCESS',
              severity: 'HIGH',
              title: 'Bulk process.env object access',
              detail: 'process.env (full object)',
              why: 'Accesses the entire process.env object directly (e.g., serialization or iteration over all secrets).',
              file: filePath, line, snippet,
            });
          }
        }

        // global['eval'] / globalThis['Function']
        if (
          node.computed &&
          node.object?.type === 'Identifier' &&
          (node.object.name === 'global' || node.object.name === 'globalThis')
        ) {
          const prop = resolveStaticString(node.property);
          if (prop === 'eval' || prop === 'Function') {
            record({
              category: 'DYNAMIC_EXEC',
              severity: 'CRITICAL',
              title: 'Obfuscated global code execution',
              detail: `${node.object.name}["${prop}"] evasion`,
              why: 'Uses computed property lookup on the global object to evade simple static checks.',
              file: filePath, line, snippet,
            });
          }
        }
      },

      Literal(node) {
        if (typeof node.value !== 'string') return;
        const val = node.value;
        const line = node.loc?.start?.line;
        const snippet = getLineSnippet(lines, line);

        if (/^https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i.test(val)) {
          try {
            const url = new URL(val);
            if (!IGNORED_URL_HOSTS.has(url.hostname.toLowerCase())) {
              record({
                category: 'NETWORK_HOST',
                severity: 'MEDIUM',
                title: 'New external URL host',
                detail: `URL host: ${url.hostname}`,
                why: 'Introduces a reference to an external domain not present in the previous version.',
                file: filePath, line, snippet,
              });
            }
          } catch {
            // ignore malformed URLs
          }
        }

        for (const pattern of SENSITIVE_PATHS) {
          if (pattern.test(val) && val.length < 120) {
            record({
              category: 'SENSITIVE_PATH',
              severity: 'HIGH',
              title: 'Sensitive local path reference',
              detail: `sensitive path literal ("${val}")`,
              why: 'References a path commonly associated with credentials, SSH keys, or secrets.',
              file: filePath, line, snippet,
            });
            break;
          }
        }

        if (val.length >= 100 && !/\s/.test(val) && shannonEntropy(val) > 5.3) {
          record({
            category: 'OBFUSCATION',
            severity: 'MEDIUM',
            title: 'High-entropy string literal',
            detail: `high-entropy string (${val.length} chars)`,
            why: 'High-entropy blobs often indicate obfuscated code, embedded keys, or encoded payloads.',
            file: filePath, line, snippet,
          });
        }
      },
    });
  }

  return { hooks, dependencies, capabilityMap, unparsedFiles };
}