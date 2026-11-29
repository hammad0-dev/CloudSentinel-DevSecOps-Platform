'use strict';
// Containers log to stdout so Loki (Grafana Alloy tails pod stdout/stderr) gets a stream for every deployed project:
// generated Node.js images preload a request logger, Python output is unbuffered, gunicorn logs to stdout, and the
// Minikube and EKS manifests set the same environment. No cluster; Docker only for the optional image check.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const D = require('../services/deployment');
const W = require('../services/eksWorkload');

// The engine's pinned registry (from its own constants; no account ID in this file).
const REGISTRY = `${W.ACCOUNT}.dkr.ecr.${W.REGION}.amazonaws.com`;

test('generated Node.js Dockerfile preloads the stdout request logger (exact content, read-only, before USER)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'log-node-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ scripts: { start: 'node index.js' } }));
  const f = D.generateDockerfileContent('node', dir);
  const b64 = f.match(/echo ([A-Za-z0-9+/=]+) \| base64 -d > \/opt\/cloudsentinel\/stdout-log\.cjs && chmod 0444/)[1];
  assert.equal(Buffer.from(b64, 'base64').toString(), D.STDOUT_LOGGER);
  assert.match(f, /ENV NODE_ENV=production PORT=3000 NODE_OPTIONS=--require=\/opt\/cloudsentinel\/stdout-log\.cjs/);
  assert.ok(f.indexOf('stdout-log.cjs') < f.indexOf('USER node'), 'written as root, read by the app user');
  assert.match(D.generateDockerfileContent('python', dir), /ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1/);
});

test('the logger writes one JSON line at start and per request, without the query string, and never changes responses', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'log-run-'));
  const preload = path.join(dir, 'stdout-log.cjs');
  fs.writeFileSync(preload, D.STDOUT_LOGGER);
  const app = `const s=require('http').createServer((q,r)=>{r.statusCode=q.url.startsWith('/missing')?404:200;r.end('body')}).listen(0,'127.0.0.1',async()=>{const p=s.address().port;
    for(const u of ['/health?token=abc123','/missing'])await new Promise(ok=>require('http').get('http://127.0.0.1:'+p+u,res=>{let b='';res.on('data',d=>b+=d);res.on('end',()=>{process.stderr.write('body='+b+'\\n');ok()})}));
    setTimeout(()=>s.close(),50)})`;
  const child = spawn(process.execPath, ['-e', app], { env: { PATH: process.env.PATH, NODE_OPTIONS: `--require=${preload}` }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '', err = '';
  child.stdout.on('data', d => { out += d; }); child.stderr.on('data', d => { err += d; });
  await new Promise(r => child.on('close', r));
  const lines = out.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(lines[0].msg, 'process started');
  assert.deepEqual(lines.filter(l => l.msg === 'request').map(l => [l.method, l.path, l.status]), [['GET', '/health', 200], ['GET', '/missing', 404]]);
  assert.ok(lines.every(l => l.level === 'info' && !Number.isNaN(Date.parse(l.time))));
  assert.doesNotMatch(out, /abc123|token=/, 'query strings (tokens) are never logged');
  assert.equal((err.match(/body=body/g) || []).length, 2, 'responses unchanged');
});

test('Minikube and EKS manifests set unbuffered Python output and gunicorn logs to stdout', () => {
  const mk = D.generateK8sManifests('demo', 'cloudsentinel-p29:run-1', 8080, 'python', 'cloudsentinel-p-29').deployment;
  const eks = D.generateK8sManifests('p29-app', `${REGISTRY}/cloudsentinel/p-29-app:v1`, 8080, 'python', 'cloudsentinel-p-29', { target: 'eks', serviceAccountName: 'p29-app', secrets: ['p29-app-secrets'] }).deployment;
  for (const m of [mk, eks]) {
    assert.match(m, /env:\n {12}- name: PYTHONUNBUFFERED\n {14}value: "1"\n {12}- name: GUNICORN_CMD_ARGS\n {14}value: "--access-logfile - --error-logfile -"/);
  }
  assert.match(eks, /value: "--access-logfile - --error-logfile -"\n {10}envFrom:\n {12}- configMapRef:/, 'envFrom (config, secrets) still follows');
});

const dockerReady = () => spawnSync('docker', ['image', 'inspect', 'node:22-alpine'], { stdio: 'ignore' }).status === 0;
test('real image: the generated Node.js image logs requests to stdout (read-only root, non-root user)', { skip: !dockerReady() && 'docker or node:22-alpine not available locally', timeout: 180000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'log-img-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 't', version: '1.0.0', scripts: { start: 'node index.js' } }));
  fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ name: 't', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 't', version: '1.0.0' } } }));
  fs.writeFileSync(path.join(dir, 'index.js'), "require('http').createServer((q,r)=>r.end('ok')).listen(3000)");
  fs.writeFileSync(path.join(dir, 'Dockerfile'), D.generateDockerfileContent('node', dir));
  const tag = 'cloudsentinel-stdout-log-test:1';
  try {
    assert.equal(spawnSync('docker', ['build', '-q', '-t', tag, '.'], { cwd: dir, stdio: 'ignore', timeout: 150000 }).status, 0);
    const id = spawnSync('docker', ['run', '-d', '--read-only', '--user', '1000:1000', tag], { encoding: 'utf8' }).stdout.trim();
    try {
      await new Promise(r => setTimeout(r, 1500));
      spawnSync('docker', ['exec', id, 'node', '-e', "require('http').get('http://127.0.0.1:3000/health?token=x',r=>r.resume())"], { stdio: 'ignore' });
      await new Promise(r => setTimeout(r, 500));
      const logs = spawnSync('docker', ['logs', id], { encoding: 'utf8' });
      const reqs = (logs.stdout || '').split('\n').filter(l => l.startsWith('{')).map(l => JSON.parse(l)).filter(l => l.msg === 'request');
      assert.deepEqual(reqs.map(l => [l.path, l.status]), [['/health', 200]]);
    } finally { spawnSync('docker', ['rm', '-f', id], { stdio: 'ignore' }); }
  } finally { spawnSync('docker', ['rmi', '-f', tag], { stdio: 'ignore' }); fs.rmSync(dir, { recursive: true, force: true }); }
});
