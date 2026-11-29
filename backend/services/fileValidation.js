'use strict';
// The repository's own deployment files (docs/pipeline-files.md).
//
// Detection: the repo's Dockerfile, Kubernetes manifests (k8s/, kubernetes/, deploy/ or the root, files named
// *deployment* / *service* .yaml|.yml) and Terraform (*.tf outside .terraform, node_modules, .git). Present files are
// used; only what is missing is generated. Each run records per file kind "existing" or "generated"
// (pipeline_executions.file_sources).
//
// NEEDS FIX: before DAST and Promote the user's OWN files are validated: docker build (Dockerfile), kubectl client
// dry-run + server dry-run with Kyverno admission (manifests) and terraform validate (Terraform). An error in one of
// them ends the run with status NEEDS_FIX (not FAILED) and stores, per problem, the file, line, exact error and a
// plain-language fix hint. Generated files are never checked here: their errors stay ordinary stage failures.
// Infrastructure errors (Docker daemon, network, cluster unreachable) are not the user's fault and are NOT NEEDS_FIX.
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const clip = (s, n = 600) => String(s ?? '').replace(/\u001b\[[0-9;]*m/g, '').trim().slice(0, n);
const SKIP_DIRS = new Set(['.git', '.terraform', 'node_modules', '.venv', 'venv', '__pycache__', 'k8s-generated']);

class NeedsFixError extends Error {
  constructor(problems) {
    const list = problems.slice(0, 20);
    super(`Needs fix: ${list.map(p => `${p.file}${p.line ? `:${p.line}` : ''} ${p.error}`.slice(0, 160)).join('; ')}`.slice(0, 900));
    this.code = 'NEEDS_FIX';
    this.nonRetryable = true;
    this.problems = list;
  }
}

// Not the user's file: the tool or the environment failed. Such errors stay ordinary failures.
const INFRA = /Temporary failure in name resolution|Could not fetch URL|Cannot connect to the Docker daemon|docker daemon|dial tcp|i\/o timeout|TLS handshake timeout|connection refused|no space left on device|Unable to connect to the server|the server could not find the requested resource|context deadline exceeded|Failed to query available provider packages|could not connect to registry|failed to install provider|timed out|ETIMEDOUT|ECONNRESET|EAI_AGAIN/i;
// Errors that can only come from the file itself (parsing, unknown fields): they win over infrastructure noise in
// the same output (kubectl can print a YAML error and an unrelated connection error together).
const PARSE = /dockerfile parse error|unknown instruction|error parsing|error converting YAML|yaml: line \d+|unknown field|missing required field|Unsupported argument|Missing required argument|Unsupported block type|Argument or block definition required/i;
const isInfra = text => INFRA.test(String(text || '')) && !PARSE.test(String(text || ''));

// ---- detection -------------------------------------------------------------------------------------------------
function findManifestDir(repoDir) {
  for (const dir of ['k8s', 'kubernetes', 'deploy', '.'].map(d => path.join(repoDir, d))) {
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) continue;
    const files = fs.readdirSync(dir).filter(f => /\.(ya?ml)$/.test(f) && /(deployment|service)/.test(f));
    if (files.length) return { dir, files: files.map(f => path.relative(repoDir, path.join(dir, f))) };
  }
  return null;
}

function terraformDirs(repoDir, { maxDepth = 4, maxDirs = 10 } = {}) {
  const out = [];
  const walk = (dir, depth) => {
    if (depth > maxDepth || out.length >= maxDirs) return;
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (entries.some(e => e.isFile() && e.name.endsWith('.tf'))) out.push(dir);
    for (const e of entries) if (e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.isSymbolicLink()) walk(path.join(dir, e.name), depth + 1);
  };
  walk(repoDir, 0);
  return out;
}

// { dockerfile, manifests, terraform } as "existing" | "missing" | "none" plus the paths of the existing files.
function detect(repoDir) {
  const manifests = findManifestDir(repoDir);
  const tf = terraformDirs(repoDir);
  return {
    dockerfile: fs.existsSync(path.join(repoDir, 'Dockerfile')) ? 'existing' : 'missing',
    manifests: manifests ? 'existing' : 'missing',
    terraform: tf.length ? 'existing' : 'none',
    manifestDir: manifests?.dir || null, manifestFiles: manifests?.files || [],
    terraformDirs: tf.map(d => path.relative(repoDir, d) || '.'),
  };
}

// What the run records: missing files are generated (Dockerfile, manifests). Terraform that the repo does not have
// is generated only at Promote for EKS projects (the engine template), otherwise there is none.
function sources(found, { promoteTarget = 'none' } = {}) {
  return {
    dockerfile: found.dockerfile === 'existing' ? 'existing' : 'generated',
    manifests: found.manifests === 'existing' ? 'existing' : 'generated',
    terraform: found.terraform === 'existing' ? 'existing' : promoteTarget === 'eks' ? 'generated' : 'none',
  };
}

// ---- hints -----------------------------------------------------------------------------------------------------
const DOCKER_HINTS = [
  [/unknown instruction:?\s*(\S+)/i, m => `"${m[1]}" is not a Dockerfile instruction. Check its spelling (FROM, RUN, COPY, WORKDIR, ENV, EXPOSE, USER, CMD ...).`],
  [/failed to (compute cache key|calculate checksum)|not found: not found|COPY failed|no such file or directory/i, () => 'A COPY or ADD source does not exist in the repository. Fix the path (it is relative to the repository root) or add the file.'],
  [/pull access denied|manifest unknown|not found: manifest|failed to resolve source metadata|repository does not exist/i, () => 'The base image in FROM does not exist or is private. Use an existing public image and tag, for example python:3.11-slim or node:22-alpine.'],
  [/did not complete successfully|returned a non-zero code|exit code: \d+/i, () => 'A RUN command failed. Run the same command locally (for example pip install -r requirements.txt or npm ci) and fix the error it prints; check that the lock file matches package.json.'],
  [/dockerfile parse error|parse error|unexpected|empty continuation line/i, () => 'The Dockerfile has a syntax error on this line. Check quotes, brackets in CMD/ENTRYPOINT (JSON form needs double quotes) and line continuations.'],
];
const MANIFEST_HINTS = [
  [/yaml: line \d+|error converting YAML|mapping values are not allowed|did not find expected/i, () => 'The YAML is not valid on this line. Check the indentation (spaces only, no tabs) and that each key is followed by ": ".'],
  [/unknown field "([^"]+)"/i, m => `"${m[1]}" is not a valid field here. Check the spelling and the level of indentation against the Kubernetes API reference.`],
  [/missing required field "([^"]+)"/i, m => `Add the required field "${m[1]}".`],
  [/apiVersion|no matches for kind|could not find the requested resource/i, () => 'apiVersion or kind is wrong. Use apps/v1 for Deployment and v1 for Service.'],
  [/must contain deployment|is not a valid NodePort|Rendered manifests/i, () => 'The manifests must contain a Deployment and a Service for the application; name both after the project as shown in the error.'],
  [/invalid value|Invalid value/i, () => 'A field has a value Kubernetes does not accept. Use the value format shown in the error.'],
];
const KYVERNO_HINTS = [
  [/non-?root|runAsNonRoot|run-as-non-root/i, 'Set securityContext.runAsNonRoot: true and a non-zero runAsUser for every container.'],
  [/privileged/i, 'Remove privileged: true (set securityContext.privileged: false).'],
  [/limit|resources/i, 'Set resources.limits.cpu and resources.limits.memory (and requests) for every container.'],
  [/latest|image tag|digest/i, 'Do not use the latest tag; pin the image to a version.'],
  [/privilege.?escalation/i, 'Set securityContext.allowPrivilegeEscalation: false.'],
  [/capabilit/i, 'Drop all capabilities: securityContext.capabilities.drop: ["ALL"].'],
  [/read.?only/i, 'Set securityContext.readOnlyRootFilesystem: true (mount an emptyDir for paths the app writes to).'],
  [/host(Path|Network|PID|IPC|Port)/i, 'Remove hostPath volumes and hostNetwork/hostPID/hostIPC/hostPort.'],
  [/seccomp/i, 'Set securityContext.seccompProfile.type: RuntimeDefault.'],
];
const TERRAFORM_HINTS = [
  [/Unsupported argument/i, 'This argument does not exist for the resource or block. Check the spelling against the provider documentation, or remove it.'],
  [/Missing required argument/i, 'Add the required argument named in the error.'],
  [/Reference to undeclared (resource|input variable|local value|module)/i, 'The referenced name is not declared. Declare it (resource, variable or locals block) or fix the reference.'],
  [/Unsupported block type/i, 'This block is not allowed here. Check the block name and where it is nested.'],
  [/Invalid reference|Invalid expression|Argument or block definition required|Unclosed configuration block|Invalid character/i, 'The HCL syntax is invalid on this line. Check brackets, quotes and = signs.'],
  [/Duplicate/i, 'The same name is declared twice. Rename or remove one of them.'],
  [/Incorrect attribute value type|Inappropriate value/i, 'The value has the wrong type (for example a string where a number or list is expected).'],
];
const pick = (rules, text, fallback) => { for (const [re, h] of rules) { const m = String(text).match(re); if (m) return typeof h === 'function' ? h(m) : h; } return fallback; };

// ---- parsers ---------------------------------------------------------------------------------------------------
// docker build (BuildKit or classic) error text -> problem on Dockerfile with the failing line.
function dockerProblem(text, dockerfileText = '') {
  const s = clip(text, 4000);
  let line = null;
  const m = s.match(/Dockerfile:(\d+)/) || s.match(/line (\d+)/i);
  if (m) line = Number(m[1]);
  if (!line) {
    // "failed to process / unknown instruction: FORM" or a step number: locate the instruction in the file.
    const instr = s.match(/unknown instruction:?\s*(\S+)/i)?.[1];
    if (instr) { const i = String(dockerfileText).split('\n').findIndex(l => l.trim().split(/\s+/)[0]?.toUpperCase() === instr.toUpperCase()); if (i >= 0) line = i + 1; }
  }
  const errorLine = s.split('\n').map(l => l.trim()).filter(l => /^ERROR|error:|failed to|unknown instruction|not found|did not complete|parse error/i.test(l)).pop() || s.split('\n').filter(Boolean).pop() || 'docker build failed';
  return { kind: 'dockerfile', file: 'Dockerfile', line, error: clip(errorLine.replace(/^ERROR:?\s*/, ''), 400), hint: pick(DOCKER_HINTS, s, 'Fix the Dockerfile so that "docker build ." succeeds locally.') };
}

// Line of the first occurrence of `needle` in a repository file (1-based), or null.
function lineOf(repoDir, file, needle) {
  try { const i = fs.readFileSync(path.join(repoDir, file), 'utf8').split('\n').findIndex(l => l.includes(needle)); return i >= 0 ? i + 1 : null; } catch { return null; }
}
// The manifest file that defines a resource name (for Kyverno messages "Deployment/ns/name").
function fileFor(repoDir, files, name) {
  if (name) for (const f of files) { const line = lineOf(repoDir, f, `name: ${name}`); if (line) return { file: f, line }; }
  return { file: files[0] || 'manifests', line: null };
}

// kubectl client/server dry-run error -> problems.
function manifestProblems(text, { repoDir, files = [] } = {}) {
  const s = clip(text, 4000);
  let file = null, line = null;
  const f = s.match(/error (?:parsing|validating) "?([^":\s]+\.ya?ml)"?/i) || s.match(/([A-Za-z0-9_./-]+\.ya?ml)/);
  if (f) file = files.find(x => x === f[1] || x.endsWith(`/${path.basename(f[1])}`) || path.basename(x) === path.basename(f[1])) || path.basename(f[1]);
  const l = s.match(/yaml: line (\d+)/i) || s.match(/line (\d+)/i);
  if (l) line = Number(l[1]);
  const field = s.match(/unknown field "([^"]+)"/i)?.[1];
  if (!line && field && file) line = lineOf(repoDir, file, field.split('.').pop());
  const lines = s.split('\n').map(x => x.trim().replace(/^.*?failed \(exit \d+\):\s*/, ''));
  const error = lines.find(x => PARSE.test(x)) || lines.filter(x => /error|invalid|unknown|missing|failed/i.test(x)).pop() || s;
  return [{ kind: 'manifest', file: file || files[0] || 'manifests', line, error: clip(error, 400), hint: pick(MANIFEST_HINTS, s, 'Fix the manifest so that "kubectl apply --dry-run=server -f <file>" succeeds.') }];
}

// Kyverno admission denial (kubernetesPolicy.parseKyvernoDenial result) -> one problem per violated rule.
function kyvernoProblems(denial, { repoDir, files = [] } = {}) {
  const resource = (denial.resources || [])[0] || '';
  const name = resource.split('/').pop();
  const where = fileFor(repoDir, files, name);
  const rules = denial.violations?.length ? denial.violations : [{ policy: 'kyverno', rule: 'admission', message: 'admission denied by Kyverno' }];
  return rules.map(v => ({ kind: 'kyverno', file: where.file, line: where.line, error: clip(`Kyverno policy ${v.policy}/${v.rule}: ${v.message}`, 400), hint: pick(KYVERNO_HINTS.map(([re, h]) => [re, h]), `${v.policy} ${v.rule} ${v.message}`, 'Change the manifest so that it satisfies this cluster admission policy.') }));
}

// terraform validate -json diagnostics -> problems (paths relative to the repository).
function terraformProblems(json, dirRel) {
  let d; try { d = typeof json === 'string' ? JSON.parse(json) : json; } catch { return null; }
  if (!d || d.valid === true) return [];
  return (d.diagnostics || []).filter(x => x.severity === 'error').slice(0, 10).map(x => ({
    kind: 'terraform', file: path.join(dirRel === '.' ? '' : dirRel, x.range?.filename || 'main.tf'), line: x.range?.start?.line || null,
    error: clip(`${x.summary}${x.detail ? `: ${x.detail}` : ''}`, 400), hint: pick(TERRAFORM_HINTS, `${x.summary} ${x.detail || ''}`, 'Fix the Terraform so that "terraform validate" succeeds.'),
  }));
}

// ---- terraform validate ----------------------------------------------------------------------------------------
function runTool(cmd, args, { cwd, env, timeout = 300000 }) {
  return new Promise(resolve => {
    let out = '', err = '', done = false;
    const p = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    const t = setTimeout(() => { if (!done) { p.kill('SIGKILL'); resolve({ code: 124, stdout: out, stderr: `${err}\ntimed out` }); done = true; } }, timeout);
    p.stdout.on('data', d => { if (out.length < 1e6) out += d; });
    p.stderr.on('data', d => { if (err.length < 1e6) err += d; });
    p.on('error', e => { if (!done) { clearTimeout(t); done = true; resolve({ code: 127, stdout: out, stderr: e.message }); } });
    p.on('close', code => { if (!done) { clearTimeout(t); done = true; resolve({ code, stdout: out, stderr: err }); } });
  });
}

// Returns { status: 'valid' | 'invalid' | 'skipped', problems, reason? }. init -backend=false never touches remote
// state; a provider download failure is an infrastructure problem (skipped, not NEEDS_FIX).
async function terraformValidate(repoDir, dirs, { run = runTool, bin = process.env.INFRA_TERRAFORM_BIN || 'terraform', env = process.env } = {}) {
  const toolEnv = { PATH: env.PATH || '/usr/bin:/bin', HOME: env.HOME, TF_IN_AUTOMATION: 'true', TF_INPUT: '0', CHECKPOINT_DISABLE: '1', ...(env.INFRA_TF_PLUGIN_CACHE_DIR ? { TF_PLUGIN_CACHE_DIR: env.INFRA_TF_PLUGIN_CACHE_DIR } : {}) };
  const problems = [], skipped = [];
  for (const rel of dirs) {
    const cwd = path.join(repoDir, rel);
    const init = await run(bin, ['init', '-backend=false', '-input=false', '-no-color'], { cwd, env: toolEnv, timeout: 300000 });
    if (init.code !== 0) {
      const text = `${init.stderr}\n${init.stdout}`;
      if (init.code === 127 || isInfra(text)) { skipped.push(`${rel}: ${init.code === 127 ? 'terraform is not installed' : 'providers could not be downloaded'}`); continue; }
      // init parses the configuration first: its errors are the user's. validate -json still reports them with
      // file and line; otherwise every "Error:" block of the init output that names a file is used.
      const v = await run(bin, ['validate', '-json', '-no-color'], { cwd, env: toolEnv, timeout: 120000 });
      const fromValidate = terraformProblems(v.stdout, rel);
      if (fromValidate?.length) { problems.push(...fromValidate); continue; }
      const blocks = text.split(/^Error: /m).slice(1).map(b => ({ summary: b.split('\n')[0].trim(), at: b.match(/on ([^\s,]+\.tf) line (\d+)/), detail: b.split('\n').map(l => l.trim()).filter(Boolean).pop() }));
      const located = blocks.filter(b => b.at);
      for (const b of (located.length ? located : blocks.slice(-1)).slice(0, 10)) {
        problems.push({ kind: 'terraform', file: path.join(rel === '.' ? '' : rel, b.at?.[1] || 'main.tf'), line: b.at ? Number(b.at[2]) : null, error: clip(`${b.summary}${b.detail && b.detail !== b.summary ? `: ${b.detail}` : ''}`, 400), hint: pick(TERRAFORM_HINTS, `${b.summary} ${b.detail}`, 'Fix the Terraform so that "terraform init" and "terraform validate" succeed.') });
      }
      continue;
    }
    const v = await run(bin, ['validate', '-json', '-no-color'], { cwd, env: toolEnv, timeout: 120000 });
    const found = terraformProblems(v.stdout, rel);
    if (found === null) { skipped.push(`${rel}: terraform validate gave no result`); continue; }
    problems.push(...found);
  }
  return { status: problems.length ? 'invalid' : skipped.length && !problems.length && skipped.length === dirs.length ? 'skipped' : 'valid', problems, ...(skipped.length ? { reason: skipped.join('; ').slice(0, 300) } : {}) };
}

module.exports = { NeedsFixError, detect, sources, findManifestDir, terraformDirs, dockerProblem, manifestProblems, kyvernoProblems, terraformProblems, terraformValidate, isInfra, runTool };
