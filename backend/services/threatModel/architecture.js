'use strict';
// Module 3 FE-1 / FE-2: architecture model of a cloned repository for threat modeling.
//
// Static and deterministic: only repository files are read (bounded, through eksWorkload.localSource) and every
// component, flow and fact carries the file (and line where possible) that produced it. Secret VALUES are never read
// into the model: environment variables are kept by name only, and a hard-coded credential is recorded as file:line.
//
// Output: { architecture, components, flows, trustBoundaries, routes, facts, partial, notes, sources }
//   component: { id, name, type: external_entity|process|data_store, kind, stack, framework, port, boundary,
//                public, evidence: [{ file, line? }], facts }
//   flow:      { id, from, to, protocol, port, crossesTrustBoundary, carries: [user_data|credentials|secrets|code] }
const path = require('node:path');
const eks = require('../eksWorkload');
const { analyze } = require('../repositoryArchitecture');

// Kubernetes YAML, Terraform and TypeScript are read in addition to what the EKS generator reads.
const EXTRA = /\.(ya?ml|tf|ts)$/;
const READ_BOUNDS = { maxPaths: 5000, maxFiles: 400, maxBytes: 262144, lenient: true, extra: EXTRA };

const BOUNDARIES = [
  { id: 'internet', name: 'Internet', description: 'Untrusted: end users and third-party services such as GitHub.' },
  { id: 'build', name: 'Build (CI)', description: 'CloudSentinel pipeline: clones, scans, builds and deploys the code.' },
  { id: 'cluster', name: 'Cluster', description: 'Kubernetes namespace of the project (Minikube staging, EKS when promoted).' },
  { id: 'data', name: 'Data tier', description: 'Databases and secret storage.' },
];

const SECRET_NAME = /(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|API_?KEY|ACCESS_?KEY|CLIENT_KEY|SIGNING|JWT)/;
const DB_PORTS = { PostgreSQL: 5432, MySQL: 3306, MongoDB: 27017, Redis: 6379, SQLite: null };
const DB_PROTOCOL = { PostgreSQL: 'postgresql', MySQL: 'mysql', MongoDB: 'mongodb', Redis: 'redis', SQLite: 'file' };

const lineOf = (text, index) => text.slice(0, index).split('\n').length;
function firstMatch(text, re) { const m = re.exec(text); return m ? { index: m.index, match: m } : null; }
function* matches(text, re) { const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'); let m; while ((m = g.exec(text))) { yield m; if (m[0] === '') g.lastIndex++; } }
const uniqEvidence = list => { const seen = new Set(); return list.filter(e => { const k = `${e.file}:${e.line || ''}`; if (seen.has(k)) return false; seen.add(k); return true; }); };

// ---- routes ----------------------------------------------------------------------------------------------------
const ROUTE_PATTERNS = [
  // Express / Koa / Fastify style: app.get('/x'), router.post("/y"), api.delete(`/z`)
  { stack: 'node', re: /\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|all|route)\(\s*['"`]([^'"`\n]{1,200})['"`]/g, method: m => m[2], path: m => m[3], owner: m => m[1] },
  // Flask: @app.route('/x', methods=['POST']), @bp.route; Flask 2 / FastAPI: @app.get('/x'), @router.post('/y')
  { stack: 'python', re: /^[ \t]*@([A-Za-z_][\w.]*)\.(route|get|post|put|patch|delete|api_route)\(\s*[rRbBuU]?['"]([^'"\n]{0,200})['"]([^\n]*)/gm, method: m => (m[2] === 'route' || m[2] === 'api_route' ? (/methods\s*=\s*\[([^\]]*)\]/.exec(m[4])?.[1].replace(/['"\s]/g, '') || 'GET') : m[2]), path: m => m[3] || '/', owner: m => m[1] },
  // Django urls.py: path('x/', view), re_path(r'^x$', view)
  { stack: 'python', file: /(^|\/)urls\.py$/, re: /\b(re_path|path|url)\(\s*[rR]?['"]([^'"\n]{0,200})['"]/g, method: () => 'ANY', path: m => '/' + m[2].replace(/^\^|\$$/g, '').replace(/^\//, ''), owner: () => 'urls' },
];
const NODE_OWNER_SKIP = /^(axios|fetch|http|https|request|got|superagent|client|res|req|map|cache|store|params|headers|searchParams|localStorage|sessionStorage|db|pool|knex|redis|this|Object|Reflect|router\.stack)$/;
const AUTH_PATH = /(log-?in|log-?out|sign-?in|sign-?up|register|token|password|passwd|auth|oauth|session|otp|2fa|mfa|verify-email|reset)/i;
const UPLOAD_PATH = /(upload|import|avatar|attachment|file|media|image)/i;
const ADMIN_PATH = /(admin|manage|internal|debug|actuator|metrics|console|superuser|staff)/i;

function routesIn(file, text, stack) {
  const out = [];
  for (const p of ROUTE_PATTERNS) {
    if (p.stack !== stack || (p.file && !p.file.test(file))) continue;
    for (const m of matches(text, p.re)) {
      const owner = p.owner(m);
      if (stack === 'node' && (NODE_OWNER_SKIP.test(owner) || !/^\/|^\*$/.test(p.path(m)))) continue;
      const method = String(p.method(m) || 'GET').toUpperCase().split(',')[0] || 'GET';
      const routePath = p.path(m).slice(0, 200);
      out.push({ method: method === 'ROUTE' ? 'ANY' : method, path: routePath, file, line: lineOf(text, m.index),
        auth: AUTH_PATH.test(routePath), upload: UPLOAD_PATH.test(routePath), admin: ADMIN_PATH.test(routePath) });
    }
  }
  return out;
}

// ---- code facts ------------------------------------------------------------------------------------------------
// Each detector: [fact, RegExp]. The first match per file is kept as evidence (file, line); never the matched text.
const CODE_DETECTORS = {
  node: [
    ['authMechanism', /require\(\s*['"](passport|jsonwebtoken|express-jwt|express-session|cookie-session|express-openid-connect|@auth0\/[\w-]+|next-auth|firebase-admin)['"]\)|from\s+['"](passport|jsonwebtoken|express-jwt|express-session|next-auth)['"]/],
    ['sessionCookies', /require\(\s*['"](express-session|cookie-session|cookie-parser)['"]\)|from\s+['"](express-session|cookie-session|cookie-parser)['"]/],
    ['rateLimit', /express-rate-limit|rate-limiter-flexible|express-slow-down|@fastify\/rate-limit|express-brute/],
    ['securityHeaders', /require\(\s*['"]helmet['"]\)|from\s+['"]helmet['"]|@fastify\/helmet|koa-helmet/],
    ['csrfProtection', /csurf|csrf-csrf|lusca|@fastify\/csrf/],
    ['logging', /require\(\s*['"](winston|pino|morgan|bunyan|log4js|pino-http)['"]\)|from\s+['"](winston|pino|morgan|bunyan|log4js)['"]/],
    ['passwordHashing', /bcrypt|argon2|scrypt|pbkdf2/],
    ['corsWildcard', /\bcors\(\s*\)|origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]/],
    ['debugMode', /app\.set\(\s*['"]env['"]\s*,\s*['"]development['"]|errorhandler\(\)|DEBUG\s*=\s*true|showStack\s*:\s*true/],
    ['sqlConcat', /\.(query|execute|raw)\(\s*(`[^`]*\$\{|['"][^'"]*(SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*\+)/i],
    ['commandExec', /require\(\s*['"]child_process['"]\)|\bexecSync\(|\bexec\(\s*[`'"]/],
    ['dynamicEval', /\beval\(|new\s+Function\(|vm\.runInNewContext|node-serialize|\bunserialize\(/],
    ['fileUpload', /require\(\s*['"](multer|busboy|formidable|express-fileupload|multiparty)['"]\)|from\s+['"](multer|busboy|formidable)['"]/],
    ['outboundFromInput', /(axios|fetch|got|request|http\.get|https\.get)\s*(\.\w+)?\(\s*req\.(query|body|params)/],
    ['dbTlsOff', /ssl\s*:\s*false|sslmode=disable/i],
    ['dbTlsUnverified', /rejectUnauthorized\s*:\s*false/],
    ['dbTlsOn', /ssl\s*:\s*(true|\{)|sslmode=(require|verify-full|verify-ca)/i],
    ['secretLiteral', /\b\w*(secret|password|passwd|api[_-]?key|token|private[_-]?key)\w*['"]?\s*[:=]\s*['"][^'"\s$`{]{8,}['"]/i],
    ['bodyLimit', /express\.json\(\s*\{[^}]*limit|bodyParser\.\w+\(\s*\{[^}]*limit|limits\s*:\s*\{\s*fileSize/],
  ],
  // Browser code of a static frontend (served by nginx / httpd / caddy). DOM sinks that parse HTML from variables.
  static: [
    ['domXss', /\.(innerHTML|outerHTML)\s*\+?=\s*(?!\s*(?:''|""|``)\s*(?:[;,)\n]|$))|insertAdjacentHTML\s*\(|document\.write(ln)?\s*\(|\.html\(\s*[^)\s]/],
    ['dynamicEval', /\beval\(|new\s+Function\(/],
    ['secretLiteral', /\b\w*(secret|password|passwd|api[_-]?key|token|private[_-]?key)\w*['"]?\s*[:=]\s*['"][^'"\s$`{]{8,}['"]/i],
  ],
  python: [
    ['authMechanism', /flask_login|flask_jwt_extended|flask_httpauth|authlib|OAuth2PasswordBearer|HTTPBearer|HTTPBasic|fastapi_users|django\.contrib\.auth|rest_framework\.permissions|@login_required|jwt\.(encode|decode)/],
    ['sessionCookies', /from\s+flask\s+import[^\n]*\bsession\b|SESSION_COOKIE|django\.contrib\.sessions|SessionMiddleware/],
    ['rateLimit', /flask_limiter|slowapi|django_ratelimit|ratelimit|throttle_classes|DEFAULT_THROTTLE/],
    ['securityHeaders', /flask_talisman|Talisman\(|SecurityMiddleware|secure\.py|SECURE_HSTS_SECONDS/],
    ['csrfProtection', /CSRFProtect|flask_wtf|CsrfViewMiddleware|csrf_protect/],
    ['logging', /^\s*import\s+logging|from\s+logging\s+import|structlog|loguru/m],
    ['passwordHashing', /generate_password_hash|bcrypt|argon2|passlib|make_password|hashlib\.pbkdf2/],
    ['corsWildcard', /CORS\(\s*app\s*\)|allow_origins\s*=\s*\[\s*['"]\*['"]|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|origins\s*=\s*['"]\*['"]/],
    ['debugMode', /\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True|FLASK_DEBUG\s*=\s*['"]?1|uvicorn\.run\([^)]*reload\s*=\s*True/m],
    ['sqlConcat', /\.(execute|executemany|raw)\(\s*(f['"]|['"][^'"]*(SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*(%|\+|\.format))/i],
    ['commandExec', /os\.system\(|os\.popen\(|subprocess\.\w+\([^)]*shell\s*=\s*True/],
    ['dynamicEval', /\beval\(|\bexec\(|pickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)|marshal\.loads/],
    ['fileUpload', /request\.files|UploadFile|FileField|FileStorage|MultiPartParser/],
    ['outboundFromInput', /requests\.(get|post|put|request)\(\s*(request\.(args|form|json)|url\b)|urlopen\(\s*request\./],
    ['dbTlsOff', /sslmode\s*=\s*['"]?disable|ssl\s*=\s*False/i],
    ['dbTlsUnverified', /sslmode\s*=\s*['"]?(allow|prefer)|ssl_cert_reqs\s*=\s*ssl\.CERT_NONE|verify\s*=\s*False/],
    ['dbTlsOn', /sslmode\s*=\s*['"]?(require|verify-full|verify-ca)|ssl\s*=\s*True|ssl_context/i],
    ['secretLiteral', /\b\w*(secret|password|passwd|api[_-]?key|token|private[_-]?key)\w*['"]?\s*[:=]\s*[rbu]?['"][^'"\s{]{8,}['"]/i],
    ['bodyLimit', /MAX_CONTENT_LENGTH|DATA_UPLOAD_MAX_MEMORY_SIZE|FILE_UPLOAD_MAX_MEMORY_SIZE/],
  ],
};
// Lines that only read configuration are not literals (os.environ.get("PASSWORD", "") etc.).
const NOT_LITERAL = /process\.env|os\.environ|getenv|config\(|settings\.|example|placeholder|changeme|your[_-]|<[^>]+>|\$\{|xxxx|\*\*\*\*/i;

// The assigned name must be a credential (not SECRET_DIR / TOKEN_URL / PASSWORD_FIELD ...) and the value must not
// look like a path, URL or identifier list. Only this yes/no is kept; the value is never stored.
function literalIsCredential(lineText) {
  const m = /\b([A-Za-z_][\w-]*)\s*[:=]\s*[rbu]?['"]([^'"]*)['"]/.exec(lineText);
  if (!m) return false;
  if (/(DIR|PATH|FILE|NAME|URL|URI|HOST|HEADER|FIELD|KEY_ID|LENGTH|PREFIX|TYPE|PARAM|COOKIE_NAME|ENDPOINT|LABEL|MESSAGE|MSG)$/i.test(m[1])) return false;
  if (/^(\/|\.\/|https?:|[\w.-]+\/[\w.-]+)/.test(m[2]) || /\s/.test(m[2])) return false;
  return true;
}

function codeFacts(files, stack) {
  const facts = {};
  const detectors = CODE_DETECTORS[stack] || [];
  for (const [file, text] of files) {
    if (/(^|\/)(test|tests|__tests__|spec)\//.test(file) || /\.(test|spec)\.[jt]s$/.test(file)) continue;
    for (const [fact, re] of detectors) {
      const hit = firstMatch(text, re);
      if (!hit) continue;
      const line = lineOf(text, hit.index);
      if (fact === 'secretLiteral') {
        const lineText = text.split('\n')[line - 1] || '';
        if (NOT_LITERAL.test(lineText) || /\.env\.(example|sample)$/.test(file) || !literalIsCredential(lineText)) continue;
      }
      (facts[fact] ||= []).push({ file, line });
    }
  }
  for (const k of Object.keys(facts)) facts[k] = uniqEvidence(facts[k]).slice(0, 10);
  return facts;
}

// ---- nginx configuration of a static frontend ---------------------------------------------------------------------
// files: [[path, text]] of the component's nginx configuration (eksWorkload.NGINX_CONF). Evidence is file:line, never text.
const NGINX_SECURITY_HEADER = /\badd_header\s+(Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|Referrer-Policy)\b/gi;
const NGINX_REQUEST_VAR = /\$(host|http_\w+|arg_\w+|request_uri|uri|args)\b/;
function nginxFacts(files) {
  const facts = {};
  const add = (k, file, line, extra = {}) => (facts[k] ||= []).push({ file, line, ...extra });
  for (const [file, raw] of files) {
    const text = raw.replace(/#[^\n]*/g, ''); // comments out, line numbers kept
    const locations = [...matches(text, /\blocation\s+(?:[=~*^]+\s+)?(\S+)\s*\{/)].map(m => ({ index: m.index, path: m[1] }));
    for (const m of matches(text, NGINX_SECURITY_HEADER)) add('securityHeaders', file, lineOf(text, m.index));
    for (const m of matches(text, /\blimit_(?:req|conn)(?:_zone)?\s/)) add('rateLimit', file, lineOf(text, m.index));
    for (const m of matches(text, /\bautoindex\s+on\b/)) add('autoindex', file, lineOf(text, m.index));
    for (const m of matches(text, /\bssl_certificate\b|\blisten\s[^;]*\bssl\b/)) add('tls', file, lineOf(text, m.index));
    for (const m of matches(text, /\bproxy_pass\s+([^;]+);/)) {
      const line = lineOf(text, m.index), location = [...locations].reverse().find(l => l.index < m.index);
      const fromRequest = NGINX_REQUEST_VAR.test(m[1]);
      add('proxies', file, line, { path: location?.path || '/', fromRequest });
      if (fromRequest) add('proxyFromRequest', file, line);
    }
  }
  for (const k of Object.keys(facts)) facts[k] = uniqEvidence(facts[k]).slice(0, 10);
  return facts;
}

// ---- Dockerfile / compose / Kubernetes / Terraform ---------------------------------------------------------------
function dockerfileFacts(file, text) {
  const lines = text.split('\n');
  const out = { file, exposes: [], user: null, baseImage: null, secretEnv: [], remoteAdd: null, healthcheck: false };
  lines.forEach((raw, i) => {
    const l = raw.trim(), line = i + 1;
    let m;
    if ((m = /^FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(l))) out.baseImage = { image: m[1], line, pinned: /@sha256:/.test(m[1]) || (/:[\w.-]+$/.test(m[1].split('/').pop()) && !/:latest$/i.test(m[1])) };
    if ((m = /^EXPOSE\s+(.+)/i.exec(l))) for (const p of m[1].split(/\s+/)) { const n = parseInt(p, 10); if (n > 0 && n < 65536) out.exposes.push({ port: n, line }); }
    if ((m = /^USER\s+(\S+)/i.exec(l))) out.user = { value: m[1], line, root: /^(root|0)(:|$)/.test(m[1]) };
    if ((m = /^(ENV|ARG)\s+(.+)/i.exec(l))) for (const n of m[2].matchAll(/([A-Za-z_][A-Za-z0-9_]*)\s*[= ]/g)) if (SECRET_NAME.test(n[1].toUpperCase())) out.secretEnv.push({ name: n[1], line });
    if (/^ADD\s+https?:\/\//i.test(l)) out.remoteAdd = { line };
    if (/^HEALTHCHECK\s/i.test(l)) out.healthcheck = true;
  });
  out.runsAsRoot = !out.user || out.user.root;
  return out;
}

function composeFacts(file, text) {
  const services = [];
  let inside = false, svc = null, section = null;
  text.split('\n').forEach((line, i) => {
    if (/^services:\s*(#.*)?$/.test(line)) { inside = true; return; }
    if (inside && /^\S/.test(line) && !/^#/.test(line)) { inside = false; svc = null; }
    if (!inside) return;
    let m;
    if ((m = /^ {2}([\w.-]+):\s*(#.*)?$/.exec(line))) { svc = { name: m[1], line: i + 1, image: null, ports: [], privileged: false, environment: [], file }; services.push(svc); section = null; return; }
    if (!svc) return;
    if ((m = /^ {4}([\w-]+):/.exec(line))) section = m[1];
    if ((m = /^ {4}image:\s*["']?([^\s"'#]+)/.exec(line))) svc.image = m[1];
    if (/^ {4}privileged:\s*true/.test(line)) svc.privileged = { line: i + 1 };
    if (/^ {4}network_mode:\s*["']?host/.test(line)) svc.hostNetwork = { line: i + 1 };
    if (section === 'ports' && (m = /^ {6}-\s*["']?(?:(\d+\.\d+\.\d+\.\d+):)?(\d+)(?::(\d+))?/.exec(line))) svc.ports.push({ published: m[3] ? Number(m[2]) : null, target: Number(m[3] || m[2]), bindAll: !m[1] || m[1] === '0.0.0.0', line: i + 1 });
    if (section === 'environment' && (m = /^ {6}-?\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/.exec(line))) svc.environment.push(m[1]);
  });
  return services;
}

// Line-based reading of Kubernetes manifests (no YAML library in the backend): enough for kind, name, Service type,
// security context, resources and secret references. Anchors, aliases and templating are not interpreted.
function k8sDocs(file, text) {
  const docs = [];
  let start = 0;
  const parts = text.split(/^---\s*$/m);
  for (const part of parts) {
    const offset = start; start += part.length + 4;
    const kind = /^kind:\s*["']?(\w+)/m.exec(part);
    if (!kind) continue;
    const at = re => { const m = re.exec(part); return m ? lineOf(text, offset + m.index) : null; };
    const doc = { file, kind: kind[1], line: at(/^kind:/m), name: (/^metadata:\s*\n(?:\s+.*\n)*?\s+name:\s*["']?([\w.-]+)/m.exec(part) || [])[1] || null };
    if (doc.kind === 'Service') {
      doc.type = (/^[ \t]+type:\s*["']?(\w+)/m.exec(part) || [])[1] || 'ClusterIP';
      doc.typeLine = at(/^[ \t]+type:\s*["']?\w+/m) || doc.line;
      doc.ports = [...part.matchAll(/^[ \t]+-?\s*port:\s*(\d+)/gm)].map(m => Number(m[1]));
      doc.selector = (/selector:\s*\n\s+[\w./-]+:\s*["']?([\w.-]+)/m.exec(part) || [])[1] || null;
    }
    if (doc.kind === 'Ingress') { doc.tls = /^[ \t]+tls:/m.test(part); doc.hosts = [...part.matchAll(/^[ \t]+-?\s*host:\s*["']?([\w.*-]+)/gm)].map(m => m[1]).slice(0, 10); }
    if (/^(Deployment|StatefulSet|DaemonSet|Pod|Job|CronJob|ReplicaSet)$/.test(doc.kind)) {
      doc.workload = true;
      doc.privileged = /privileged:\s*true/.test(part) ? at(/privileged:\s*true/) : null;
      doc.allowPrivilegeEscalation = /allowPrivilegeEscalation:\s*true/.test(part) ? at(/allowPrivilegeEscalation:\s*true/) : null;
      doc.hostNetwork = /hostNetwork:\s*true/.test(part) ? at(/hostNetwork:\s*true/) : null;
      doc.hostPath = /hostPath:/.test(part) ? at(/hostPath:/) : null;
      doc.runAsNonRoot = /runAsNonRoot:\s*true/.test(part);
      doc.runAsRoot = /runAsUser:\s*0\b/.test(part) ? at(/runAsUser:\s*0\b/) : null;
      doc.readOnlyRootFilesystem = /readOnlyRootFilesystem:\s*true/.test(part);
      doc.limits = /^[ \t]+limits:/m.test(part);
      doc.secretRefs = [...part.matchAll(/(secretKeyRef|secretRef|secretName):/g)].length;
      doc.secretRefLine = doc.secretRefs ? at(/(secretKeyRef|secretRef|secretName):/) : null;
      doc.containerPorts = [...part.matchAll(/containerPort:\s*(\d+)/g)].map(m => Number(m[1]));
      doc.images = [...part.matchAll(/^[ \t]+-?\s*image:\s*["']?([^\s"'#]+)/gm)].map(m => m[1]).slice(0, 10);
    }
    if (doc.kind === 'Secret') doc.secretLine = doc.line;
    docs.push(doc);
  }
  return docs;
}

function terraformFacts(file, text) {
  const out = [];
  for (const m of matches(text, /resource\s+"(aws_db_instance|aws_rds_cluster|aws_security_group|aws_security_group_rule|aws_s3_bucket|aws_s3_bucket_acl|aws_lb|aws_elb|aws_instance)"\s+"([\w-]+)"\s*\{/)) {
    const bodyStart = m.index + m[0].length;
    let depth = 1, i = bodyStart;
    while (i < text.length && depth) { if (text[i] === '{') depth++; else if (text[i] === '}') depth--; i++; }
    const body = text.slice(bodyStart, i);
    const at = re => { const x = re.exec(body); return x ? lineOf(text, bodyStart + x.index) : null; };
    out.push({ file, type: m[1], name: m[2], line: lineOf(text, m.index),
      publiclyAccessible: at(/publicly_accessible\s*=\s*true/), unencrypted: at(/storage_encrypted\s*=\s*false/),
      openIngress: /ingress/.test(body) || m[1] === 'aws_security_group_rule' ? at(/cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0\/0"/) : null,
      publicAcl: at(/acl\s*=\s*"public-read(-write)?"/), internetFacing: m[1] === 'aws_lb' && !/internal\s*=\s*true/.test(body) ? lineOf(text, m.index) : null });
  }
  return out;
}

// ---- model ------------------------------------------------------------------------------------------------------
function idFor(kind, name) { return `${kind}:${String(name || kind).toLowerCase().replace(/[^a-z0-9._-]+/g, '-').slice(0, 60) || kind}`; }

async function readSource(repoDir) {
  return eks.localSource(repoDir, READ_BOUNDS);
}

// source: { files, code, extra, paths, truncated, skipped } (from readSource or an inline fixture)
function buildArchitecture(source, context = {}) {
  const notes = [];
  const files = source.files || {}, code = source.code || {}, extra = source.extra || {};
  const paths = source.paths || Object.keys({ ...files, ...code, ...extra });
  if (source.truncated) notes.push(`Repository larger than the analysis bounds; ${(source.skipped || []).length} item(s) not read. The model is partial.`);

  const analysis = analyze(files);
  let classification = null;
  try { classification = eks.classify({ files, code, paths }); } catch (e) { notes.push(`Layout classification failed: ${String(e.message || e).slice(0, 200)}`); }
  const units = (() => { try { return eks.unitsFrom({ files }); } catch { return []; } })();

  const dockerfiles = Object.entries(files).filter(([f]) => /(^|\/)Dockerfile[^/]*$/.test(f)).map(([f, t]) => dockerfileFacts(f, t));
  const composeServices = Object.entries(files).filter(([f]) => /(^|\/)(docker-)?compose[^/]*\.ya?ml$/i.test(f)).flatMap(([f, t]) => composeFacts(f, t));
  const yamlFiles = Object.entries(extra).filter(([f, t]) => /\.ya?ml$/.test(f) && /^(apiVersion|kind):/m.test(t) && !/(^|\/)\.github\//.test(f));
  const k8s = yamlFiles.flatMap(([f, t]) => k8sDocs(f, t));
  const terraform = Object.entries(extra).filter(([f]) => /\.tf$/.test(f)).flatMap(([f, t]) => terraformFacts(f, t));
  const envExample = Object.entries(code).filter(([f]) => /\.env\.(example|sample)$/.test(f));
  const workflowFiles = Object.keys(extra).filter(f => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(f));

  const components = [], flows = [], routes = [];
  const add = c => { components.push({ stack: null, framework: null, port: null, public: false, facts: {}, evidence: [], ...c }); return components[components.length - 1]; };

  // External entities and the CloudSentinel pipeline.
  const user = add({ id: 'user', name: 'End user (browser / API client)', type: 'external_entity', kind: 'user', boundary: 'internet', public: true,
    evidence: [{ file: 'CloudSentinel deployment', note: 'Every deployed application is reachable by users over HTTP(S).' }] });
  const github = add({ id: 'github', name: 'GitHub repository', type: 'external_entity', kind: 'github', boundary: 'internet', public: true,
    evidence: [{ file: context.repoUrl ? 'project repository URL' : 'project repository', note: 'Push events reach CloudSentinel through a signed webhook (backend/routes/webhooks.js).' }, ...workflowFiles.map(file => ({ file }))] });
  const ci = add({ id: 'ci', name: 'CloudSentinel CI/CD pipeline', type: 'process', kind: 'ci_pipeline', boundary: 'build',
    evidence: [{ file: 'backend/services/orchestrator.js', note: 'Clones, scans, builds the image and deploys to Kubernetes.' }] });

  // Application processes: one per Python / Node.js manifest.
  // The units come from eksWorkload (the same detection the EKS generator uses): Node.js and Python manifests, and a
  // sub-folder Dockerfile that serves static files (stack 'static': the frontend of a three-tier layout, no manifest).
  const appUnits = units.filter(u => u.stack === 'node' || u.stack === 'python' || u.stack === 'static');
  const classified = classification && Array.isArray(classification.components) ? classification.components : [];
  for (const u of appUnits) {
    const manifest = u.stack === 'static' ? `${u.dir}/Dockerfile` : u.stack === 'node' ? (u.dir ? `${u.dir}/package.json` : 'package.json') : (u.dir ? `${u.dir}/${u.requirements || 'requirements.txt'}` : (u.requirements || 'requirements.txt'));
    const cl = classified.find(c => c.dir === u.dir);
    const role = u.role === 'frontend' ? 'frontend' : 'backend';
    let portInfo = null;
    try { portInfo = eks.portFor(u, { files, code, paths }, cl?.entrypoint || null); } catch { portInfo = null; }
    const unitFiles = eks.unitCode(u, { code }).concat(Object.entries(extra).filter(([f]) => /\.ts$/.test(f) && (u.dir === '' || f.startsWith(u.dir + '/'))));
    const scoped = unitFiles.filter(([f]) => !appUnits.some(o => o !== u && o.dir.length > u.dir.length && (u.dir === '' || o.dir.startsWith(u.dir + '/')) && f.startsWith(o.dir + '/')));
    const facts = codeFacts(scoped, u.stack);
    // nginx configuration of a static frontend (read by eksWorkload.localSource, kept apart from the source files).
    const nginxFiles = u.stack === 'static' ? Object.entries(code).filter(([f]) => eks.NGINX_CONF.test(f) && f.startsWith(u.dir + '/')) : [];
    const web = u.stack === 'static' ? nginxFacts(nginxFiles) : {};
    const unitRoutes = u.stack === 'static' ? [] : scoped.flatMap(([f, t]) => routesIn(f, t, u.stack));
    const names = new Set();
    for (const [, t] of scoped) for (const n of eks.envNamesFrom(t)) names.add(n);
    for (const [f, t] of envExample) if (u.dir === '' || f.startsWith(u.dir + '/')) for (const n of eks.envFileNames(t)) names.add(n);
    const envNames = [...names].filter(n => eks.ENV_NAME.test(n)).sort().slice(0, 60);
    const dockerfile = dockerfiles.find(d => eks.posixDir(d.file) === u.dir) || null;
    const name = appUnits.length === 1 ? (role === 'frontend' ? 'Web frontend' : 'Application') : role === 'frontend' ? 'Frontend' : 'Backend API';
    const comp = add({ id: idFor(role, u.dir || 'app'), name: `${name}${u.dir ? ` (${u.dir}/)` : ''}`, type: 'process', kind: role,
      stack: u.stack, framework: u.framework || null, port: portInfo?.port || null, portSource: portInfo?.source || null, boundary: 'cluster', dir: u.dir,
      evidence: [{ file: manifest }, ...(dockerfile?.exposes[0] ? [{ file: dockerfile.file, line: dockerfile.exposes[0].line }] : [])] });
    if (u.stack === 'static') {
      const image = dockerfile?.baseImage?.image || '';
      Object.assign(facts, web, { webServer: /nginx/i.test(image) || nginxFiles.length ? 'nginx' : /httpd|apache/i.test(image) ? 'httpd' : /caddy/i.test(image) ? 'caddy' : 'static server' });
    }
    comp.facts = { ...facts, envNames, secretEnvNames: envNames.filter(n => SECRET_NAME.test(n)), routes: unitRoutes.length,
      dockerfile: dockerfile ? { file: dockerfile.file, runsAsRoot: dockerfile.runsAsRoot, user: dockerfile.user, baseImage: dockerfile.baseImage, secretEnv: dockerfile.secretEnv, remoteAdd: dockerfile.remoteAdd, exposes: dockerfile.exposes } : null };
    for (const r of unitRoutes) routes.push({ ...r, component: comp.id });
    if (u.role === 'unknown') notes.push(`${manifest}: no recognised web framework or start command; treated as a ${role}.`);
  }

  // Public exposure: the entry process is reachable from the internet (single app, or the frontend of a frontend +
  // backend layout); a backend behind a frontend is cluster-internal unless a manifest exposes it.
  const procs = components.filter(c => c.type === 'process' && c.kind !== 'ci_pipeline');
  const front = procs.find(c => c.kind === 'frontend');
  const entry = front || procs[0] || null;
  for (const p of procs) p.public = p === entry || procs.length === 1;

  // Containers: one per application process. The repository's own Dockerfile, or the hardened one CloudSentinel
  // generates (non-root UID 10001, pinned base) when the repository has none.
  for (const p of procs) {
    const d = p.facts.dockerfile;
    add({ id: idFor('container', p.dir || 'app'), name: `Container: ${p.name}`, type: 'process', kind: 'container', stack: p.stack, framework: p.framework, port: p.port,
      boundary: 'cluster', public: p.public, runs: p.id, dir: p.dir,
      evidence: d ? [{ file: d.file, ...(d.baseImage ? { line: d.baseImage.line } : {}) }] : [{ file: 'backend/services/eksWorkload.js', note: 'No Dockerfile in the repository: CloudSentinel generates a non-root Dockerfile.' }],
      facts: { generated: !d, ...(d ? { runsAsRoot: d.runsAsRoot, user: d.user, baseImage: d.baseImage, secretEnv: d.secretEnv, remoteAdd: d.remoteAdd, exposes: d.exposes, dockerfile: d.file } : { runsAsRoot: false }) } });
  }

  // Compose services that are not databases and not one of the units above (sidecars, proxies, workers).
  const dbImage = img => ({ postgres: 'PostgreSQL', mysql: 'MySQL', mariadb: 'MySQL', mongo: 'MongoDB', redis: 'Redis' })[String(img || '').split('/').pop().split(':')[0]] || null;
  for (const s of composeServices) {
    if (dbImage(s.image)) continue;
    const c = components.find(x => x.kind === 'container' && (x.dir === s.name || (procs.length === 1 && x.runs === procs[0].id)));
    if (c) { if (s.privileged) c.facts.privileged = { file: s.file, line: s.privileged.line }; if (s.hostNetwork) c.facts.hostNetwork = { file: s.file, line: s.hostNetwork.line }; c.evidence.push({ file: s.file, line: s.line }); }
  }

  // Kubernetes manifests from the repository (otherwise CloudSentinel's generated, hardened manifests are used).
  const workloads = k8s.filter(d => d.workload);
  const containers = components.filter(c => c.kind === 'container');
  for (const w of workloads) {
    const c = containers.find(x => w.name && (w.name.includes(x.dir || '__') || (x.dir && w.name.includes(x.dir)))) || containers[0];
    if (!c) continue;
    c.evidence.push({ file: w.file, line: w.line });
    c.facts.manifest = { file: w.file, line: w.line };
    c.facts.manifestRoot = !w.runAsNonRoot || !!w.runAsRoot ? { file: w.file, line: w.runAsRoot || w.line } : null;
    if (w.privileged) c.facts.privileged = { file: w.file, line: w.privileged };
    if (w.allowPrivilegeEscalation) c.facts.privilegeEscalation = { file: w.file, line: w.allowPrivilegeEscalation };
    if (w.hostNetwork) c.facts.hostNetwork = { file: w.file, line: w.hostNetwork };
    if (w.hostPath) c.facts.hostPath = { file: w.file, line: w.hostPath };
    if (!w.readOnlyRootFilesystem) c.facts.writableRootFs = { file: w.file, line: w.line };
    if (!w.limits) c.facts.noResourceLimits = { file: w.file, line: w.line };
    if (w.secretRefs) c.facts.mountedSecrets = { file: w.file, line: w.secretRefLine };
  }
  const services = k8s.filter(d => d.kind === 'Service');
  const ingresses = k8s.filter(d => d.kind === 'Ingress');
  for (const s of services) {
    const exposed = ['LoadBalancer', 'NodePort'].includes(s.type);
    const target = procs.find(p => s.name && p.dir && s.name.includes(p.dir)) || entry;
    const svc = add({ id: idFor(exposed && s.type === 'LoadBalancer' ? 'lb' : 'svc', s.name || s.file), name: `${s.type === 'LoadBalancer' ? 'Load balancer' : 'Service'} ${s.name || ''} (${s.type})`.replace(/\s+/g, ' '),
      type: 'process', kind: s.type === 'LoadBalancer' ? 'load_balancer' : 'k8s_service', boundary: 'cluster', port: s.ports[0] || null, public: exposed,
      evidence: [{ file: s.file, line: s.typeLine }], facts: { serviceType: s.type, routesTo: target?.id || null, tls: false } });
    if (exposed && target) target.public = true;
    if (target) flows.push({ from: svc.id, to: target.id, protocol: 'http', port: target.port, carries: ['user_data'] });
  }
  for (const ing of ingresses) {
    const lb = add({ id: idFor('ingress', ing.name || ing.file), name: `Ingress ${ing.name || ''}`.trim(), type: 'process', kind: 'load_balancer', boundary: 'cluster', public: true,
      evidence: [{ file: ing.file, line: ing.line }], facts: { serviceType: 'Ingress', tls: ing.tls, hosts: ing.hosts, routesTo: entry?.id || null } });
    if (entry) { flows.push({ from: lb.id, to: entry.id, protocol: 'http', port: entry.port, carries: ['user_data'] }); entry.public = true; }
  }
  // No repository manifests: CloudSentinel's own deployment (NodePort on Minikube staging; on EKS a LoadBalancer
  // for the public component and ClusterIP for a backend behind a frontend).
  const ownManifests = services.length || ingresses.length;
  if (!ownManifests && entry) {
    const lb = add({ id: 'lb:platform', name: 'Public load balancer (CloudSentinel-generated Service)', type: 'process', kind: 'load_balancer', boundary: 'cluster', public: true, port: entry.port,
      evidence: [{ file: 'backend/services/eksManifests.js', note: 'Generated: Service type LoadBalancer for the public component on EKS, NodePort on Minikube staging.' }],
      facts: { serviceType: 'LoadBalancer', generated: true, tls: false, routesTo: entry.id } });
    flows.push({ from: lb.id, to: entry.id, protocol: 'http', port: entry.port, carries: ['user_data'] });
  }
  const edge = components.find(c => c.kind === 'load_balancer' && c.public) || components.find(c => c.kind === 'k8s_service' && c.public) || entry;
  if (edge) {
    const authRoutes = routes.some(r => r.auth);
    const tls = edge.facts?.tls === true;
    flows.push({ from: user.id, to: edge.id, protocol: tls ? 'https' : 'http', port: tls ? 443 : (edge.port || 80), carries: ['user_data', ...(authRoutes ? ['credentials'] : [])] });
  }
  if (front) for (const b of procs.filter(p => p.kind === 'backend')) flows.push({ from: front.id, to: b.id, protocol: 'http', port: b.port, carries: ['user_data', ...(routes.some(r => r.auth && r.component === b.id) ? ['credentials'] : [])] });

  // Databases (data tier): from dependency manifests and compose images.
  const dbNames = [...new Set(analysis.databases)];
  const consumers = procs.filter(p => p.kind === 'backend').length ? procs.filter(p => p.kind === 'backend') : procs;
  for (const db of dbNames) {
    const ev = analysis.components.filter(c => (c.role === 'database-client' || c.role === 'database-service') && (c.name === db || ({ pg: 'PostgreSQL', postgres: 'PostgreSQL', mysql2: 'MySQL', psycopg2: 'PostgreSQL', 'psycopg2-binary': 'PostgreSQL', psycopg: 'PostgreSQL', asyncpg: 'PostgreSQL', pymysql: 'MySQL', mongoose: 'MongoDB', mongodb: 'MongoDB', pymongo: 'MongoDB', redis: 'Redis', sqlite3: 'SQLite', 'better-sqlite3': 'SQLite' })[c.name] === db)).map(c => ({ file: c.file }));
    const compose = composeServices.find(s => dbImage(s.image) === db);
    const published = compose?.ports.find(p => p.published && p.bindAll);
    const tf = terraform.find(t => /aws_db_instance|aws_rds_cluster/.test(t.type));
    const store = add({ id: idFor('db', db), name: `${db} database`, type: 'data_store', kind: 'database', boundary: 'data', port: DB_PORTS[db] || null,
      evidence: uniqEvidence([...ev, ...(compose ? [{ file: compose.file, line: compose.line }] : []), ...(tf ? [{ file: tf.file, line: tf.line }] : [])]),
      facts: { engine: db, managed: !!tf || (classification?.database ? 'rds' : false),
        reachableFromOutside: published ? { file: compose.file, line: published.line, port: published.published } : tf?.publiclyAccessible ? { file: tf.file, line: tf.publiclyAccessible } : null,
        unencrypted: tf?.unencrypted ? { file: tf.file, line: tf.unencrypted } : null } });
    if (!store.evidence.length) store.evidence.push({ file: 'dependency manifest', note: `${db} client library detected` });
    for (const c of consumers) {
      const tlsOff = c.facts.dbTlsOff?.[0], unverified = c.facts.dbTlsUnverified?.[0], on = c.facts.dbTlsOn?.[0];
      const dbCreds = (c.facts.envNames || []).filter(n => eks.DB_ENV.has(n) || /DB_|DATABASE|PG|MYSQL/.test(n));
      flows.push({ from: c.id, to: store.id, protocol: DB_PROTOCOL[db] || 'tcp', port: store.port,
        carries: ['user_data', ...(dbCreds.some(n => SECRET_NAME.test(n) || n === 'DATABASE_URL') ? ['credentials'] : [])],
        tls: tlsOff ? { state: 'off', ...tlsOff } : unverified ? { state: 'unverified', ...unverified } : on ? { state: 'on', ...on } : { state: 'not_detected' } });
    }
  }

  // Secret store: secret-like environment variable names, Kubernetes Secret references or Secret objects.
  const secretNames = [...new Set(procs.flatMap(p => p.facts.secretEnvNames || []))];
  const k8sSecrets = k8s.filter(d => d.kind === 'Secret');
  const mounted = components.filter(c => c.facts?.mountedSecrets);
  if (secretNames.length || k8sSecrets.length || mounted.length) {
    const store = add({ id: 'secrets', name: 'Secret store (environment / Kubernetes Secrets)', type: 'data_store', kind: 'secret_store', boundary: 'data',
      evidence: uniqEvidence([...k8sSecrets.map(s => ({ file: s.file, line: s.line })), ...mounted.map(c => c.facts.mountedSecrets), ...envExample.map(([f]) => ({ file: f })),
        ...(k8sSecrets.length || mounted.length ? [] : [{ file: 'backend/services/eksManifests.js', note: 'Generated: project secrets are injected from AWS Secrets Manager (External Secrets) or a Kubernetes Secret.' }])]),
      facts: { names: secretNames.slice(0, 30), k8sSecretObjects: k8sSecrets.map(s => ({ file: s.file, line: s.line })) } });
    for (const p of procs.filter(p => (p.facts.secretEnvNames || []).length)) flows.push({ from: store.id, to: p.id, protocol: 'env', port: null, carries: ['secrets'] });
  }

  // Build flows: GitHub → CI (webhook + clone), CI → cluster (deploy).
  flows.push({ from: github.id, to: ci.id, protocol: 'https', port: 443, carries: ['code'] });
  for (const c of components.filter(c => c.kind === 'container')) flows.push({ from: ci.id, to: c.id, protocol: 'kubernetes-api', port: 443, carries: ['code', ...(secretNames.length ? ['secrets'] : [])] });

  // Infrastructure facts that belong to the edge (Terraform security groups, public load balancers, buckets).
  const edgeComp = edge || entry;
  if (edgeComp) {
    const open = terraform.find(t => t.openIngress), acl = terraform.find(t => t.publicAcl);
    if (open) edgeComp.facts.openSecurityGroup = { file: open.file, line: open.openIngress };
    if (acl) edgeComp.facts.publicBucket = { file: acl.file, line: acl.publicAcl };
  }

  const byId = new Map(components.map(c => [c.id, c]));
  const finalFlows = flows.filter(f => byId.has(f.from) && byId.has(f.to)).map((f, i) => ({
    id: `flow-${i + 1}`, ...f, crossesTrustBoundary: byId.get(f.from).boundary !== byId.get(f.to).boundary,
    boundaries: [byId.get(f.from).boundary, byId.get(f.to).boundary] }));

  // Architecture: classify()'s layout when it is a supported container/static layout, otherwise partial.
  let architecture;
  if (classification?.result === 'STATIC_SITE') architecture = 'static';
  else if (classification && ['CONTAINER', 'CONFIRM_ENTRYPOINT'].includes(classification.result)) architecture = classification.architecture;
  else if (!procs.length && Object.keys(files).some(f => /\.html?$/.test(f))) architecture = 'static';
  else architecture = 'partial';
  const partial = architecture === 'partial' || !!source.truncated;
  if (architecture === 'partial') notes.push(classification?.reason ? `Not a standard one/two/three-tier layout: ${classification.reason}` : 'No supported Python or Node.js layout detected; only what could be detected is modeled.');
  if (architecture === 'static') {
    // Static sites are served from S3 + CloudFront by the static-site engine: no application process.
    const html = Object.keys(files).filter(f => /\.html?$/.test(f)).slice(0, 5);
    if (!procs.length) {
      const site = add({ id: 'static-site', name: 'Static website (S3 + CloudFront)', type: 'process', kind: 'frontend', boundary: 'cluster', public: true, stack: 'static',
        evidence: html.map(file => ({ file })), facts: { static: true } });
      finalFlows.push({ id: `flow-${finalFlows.length + 1}`, from: 'user', to: site.id, protocol: 'https', port: 443, carries: ['user_data'], crossesTrustBoundary: true, boundaries: ['internet', 'cluster'] });
    }
  }

  return {
    architecture, partial, notes,
    detected: { languages: analysis.languages, frameworks: analysis.frameworks, databases: analysis.databases, layoutReason: classification?.reason || analysis.reason },
    components, flows: finalFlows,
    trustBoundaries: BOUNDARIES.map(b => ({ ...b, components: components.filter(c => c.boundary === b.id).map(c => c.id) })).filter(b => b.components.length),
    routes: routes.slice(0, 300),
    sources: { read: Object.keys(files).length + Object.keys(code).length + Object.keys(extra).length, skipped: (source.skipped || []).slice(0, 20), kubernetes: k8s.map(d => `${d.file}#${d.kind}`).slice(0, 30), terraform: terraform.map(t => `${t.file}#${t.type}.${t.name}`).slice(0, 30) },
  };
}

module.exports = { buildArchitecture, readSource, routesIn, codeFacts, dockerfileFacts, composeFacts, k8sDocs, terraformFacts, SECRET_NAME, BOUNDARIES, READ_BOUNDS, path };
