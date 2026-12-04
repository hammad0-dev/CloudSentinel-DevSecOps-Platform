const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("fs");
const path = require("path");
const dbPath = require.resolve("../db");
const gitPath = require.resolve("../services/gitHelper");
const deploymentPath = require.resolve("../services/deployment");
const axiosPath = require.resolve("axios");
function mock(p, exports) { require.cache[p] = { id:p, filename:p, loaded:true, exports, children:[], paths:[] }; }
test.afterEach(() => { for (const p of [dbPath, gitPath, deploymentPath, axiosPath]) delete require.cache[p]; });
function setup(overrides = {}) {
  const queries = [];
  mock(dbPath, { query: async (sql, params) => { queries.push({sql,params}); if (overrides.query) { const r = overrides.query(sql, params); if (r) return r; } if (sql.includes("INSERT INTO image_scans")) return {rows:[{id:701}],rowCount:1}; if (sql.includes("INSERT INTO deployment_history")) return {rows:[{id:801}],rowCount:1}; if (sql.includes("SELECT id, name")) return { rows:[{id:4,name:"Demo",repo_url:"https://example.invalid/repo.git",is_private:false}] }; return {rows:[],rowCount:1}; }});
  mock(gitPath, {
    resolveCloneUrl: overrides.cloneUrl || (()=>"https://example.invalid/repo.git"),
    redactGitCredentials: overrides.redactGitCredentials || (value => String(value || "").replace(/(https?:\/\/)[^/\s@]*@/gi, (_match, scheme) => scheme + "***@")),
    gitCloneAsync: overrides.gitClone || (async(_u,d)=>fs.writeFileSync(path.join(d,"index.html"),"ok"))
  });
  mock(axiosPath, { get: overrides.httpGet || (async()=>({status:200})) });
  delete require.cache[deploymentPath]; // a second setup() in one test gets its own database mock
  const { deployProject: rawDeployProject } = require(deploymentPath);
  const deployProject = (projectId, userId, options = {}) => rawDeployProject(projectId, userId, { now:1700000000000, nonce:"abcdef123456", ...options });
  const podSpec = {automountServiceAccountToken:false,securityContext:{runAsNonRoot:true,runAsUser:10001,runAsGroup:10001,seccompProfile:{type:"RuntimeDefault"}},containers:[{name:"demo",image:"cloudsentinel-p4:manual-attempt-1-loyw3v28-abcdef123456",securityContext:{privileged:false,allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}}}]};
  const deploymentObject = {kind:"Deployment",metadata:{name:"demo",namespace:"cloudsentinel-p-4",generation:2,uid:"dep-uid-1",annotations:{"deployment.kubernetes.io/revision":"3"}},spec:{replicas:1,template:{spec:podSpec}},status:{observedGeneration:2,updatedReplicas:1,readyReplicas:1,availableReplicas:1,unavailableReplicas:0}};
  const healthy = JSON.stringify(deploymentObject);
  const service = JSON.stringify({metadata:{name:"demo",namespace:"cloudsentinel-p-4"},spec:{type:"NodePort",ports:[{nodePort:30123}]}});
  const namespaceObject = JSON.stringify({metadata:{name:"cloudsentinel-p-4",labels:{"app.kubernetes.io/managed-by":"cloudsentinel","cloudsentinel.io/project-id":"4"}}});
  const REPLICASETS = JSON.stringify({items:[
    {metadata:{name:"demo-oldhash5",labels:{app:"demo","pod-template-hash":"oldhash5"},annotations:{"deployment.kubernetes.io/revision":"2"},ownerReferences:[{kind:"Deployment",uid:"dep-uid-1"}]}},
    {metadata:{name:"demo-newhash7",labels:{app:"demo","pod-template-hash":"newhash7"},annotations:{"deployment.kubernetes.io/revision":"3"},ownerReferences:[{kind:"Deployment",uid:"dep-uid-1"}]}}]});
  const baseRunCmd = async label => label === "git source commit" ? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" : label === "docker image inspect" ? "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" : label === "trivy image scan" ? JSON.stringify({Results:[]}) : label === "kubectl get replicasets" ? REPLICASETS : label === "kubectl get deployed pods" ? JSON.stringify({items:[{metadata:{labels:{app:"demo","pod-template-hash":"newhash7"}},spec:{containers:[{name:"demo",image:"cloudsentinel-p4:manual-attempt-1-loyw3v28-abcdef123456"}]},status:{phase:"Running",containerStatuses:[{name:"demo",ready:true,imageID:"docker://sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}}]}) : label === "kubectl get namespace" ? namespaceObject : label === "kubectl security dry-run" ? JSON.stringify({kind:"List",items:[deploymentObject]}) : label === "kubectl get deployment" ? healthy : label === "kubectl get service" ? service : label === "minikube ip" ? "192.168.49.2" : label === "kubectl config get-contexts" ? "eks-cloudsentinel\nminikube" : "ok";
  const runCmd = async (...args) => { if (overrides.runCmd) { const value = await overrides.runCmd(...args); if (value !== undefined) return value; } return baseRunCmd(...args); };
  return {deployProject,queries,runCmd,deploymentObject};
}
const history = (queries,status) => queries.filter(q=>q.sql.includes("deployment_history") && q.sql.includes(`'${status}'`));
test("healthy current rollout and reachable URL records success", async()=>{ const c=setup(); const r=await c.deployProject(4,9,{runCmd:c.runCmd}); assert.equal(r.stagingUrl,"http://192.168.49.2:30123"); assert.equal(history(c.queries,"SUCCESS").length,1); });
test("rollout timeout with ImagePullBackOff records only failure", async()=>{ const c=setup({runCmd:async label=>{if(label==="kubectl rollout status")throw Error("timed out");if(label==="kubectl get pods")return JSON.stringify({items:[{status:{containerStatuses:[{state:{waiting:{reason:"ImagePullBackOff"}}}]}}]});return undefined;}}); await assert.rejects(c.deployProject(4,9,{runCmd:c.runCmd}),/ImagePullBackOff/); assert.equal(history(c.queries,"FAILED").length,1); assert.equal(history(c.queries,"SUCCESS").length,0); });
test("rollout success without ready replicas fails", async()=>{ const c=setup(); const runCmd=async label=>label==="kubectl get deployment"?JSON.stringify({...c.deploymentObject,status:{observedGeneration:2,updatedReplicas:1,readyReplicas:0,availableReplicas:0,unavailableReplicas:1}}):c.runCmd(label); await assert.rejects(c.deployProject(4,9,{runCmd}),/not ready/); assert.equal(history(c.queries,"FAILED").length,1); });
test("placeholder URL cannot become successful", async()=>{ const c=setup(); const runCmd=async label=>label==="minikube ip"?"http://minikube-url-unavailable":c.runCmd(label); await assert.rejects(c.deployProject(4,9,{runCmd}),/Invalid staging URL/); assert.equal(history(c.queries,"SUCCESS").length,0); });
test("unreachable endpoint preserves old target", async()=>{ const c=setup({httpGet:async()=>{throw Error("connection refused");}}); await assert.rejects(c.deployProject(4,9,{runCmd:c.runCmd}),/did not become ready/); assert.equal(c.queries.some(q=>q.sql.includes("UPDATE projects SET target_url")),false); assert.equal(history(c.queries,"FAILED").length,1); });

test("Docker build failure records FAILED and stops before Kubernetes", async () => {
  const labels = [];
  const c = setup({ runCmd: async label => { labels.push(label); if (label === "docker build") throw new Error("docker build failed"); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), /docker build failed/);
  assert.equal(history(c.queries, "FAILED").length, 1);
  assert.equal(history(c.queries, "SUCCESS").length, 0);
  assert.equal(labels.includes("kubectl apply"), false);
});

test("kubectl apply failure records FAILED and never checks rollout", async () => {
  const labels = [];
  const c = setup({ runCmd: async label => { labels.push(label); if (label === "kubectl apply") throw new Error("apply rejected"); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), /apply rejected/);
  assert.equal(history(c.queries, "FAILED").length, 1);
  assert.equal(history(c.queries, "SUCCESS").length, 0);
  assert.equal(labels.includes("kubectl rollout restart"), false);
});

const KYVERNO_DENIAL = `kubectl server dry-run failed (exit 1): Error from server: error when creating ".cloudsentinel-rendered.json": admission webhook "validate.kyverno.svc-fail" denied the request: \n\nresource Deployment/cloudsentinel-p-4/demo was blocked due to the following policies \n\nrequire-run-as-non-root:\n  autogen-run-as-non-root: 'validation error: Running as root is not allowed.'\n`;

test("Kyverno denial on server dry-run fails Deploy with the denial and never applies (FE-5)", async () => {
  const labels = [];
  const c = setup({ runCmd: async label => { labels.push(label); if (label === "kubectl server dry-run") throw new Error(KYVERNO_DENIAL); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), error => {
    assert.equal(error.code, "KYVERNO_POLICY_BLOCKED");
    assert.equal(error.nonRetryable, true);
    assert.match(error.message, /^Kyverno policy blocked deployment: require-run-as-non-root\/autogen-run-as-non-root: validation error: Running as root is not allowed\.$/);
    return true;
  });
  const failed = history(c.queries, "FAILED");
  assert.equal(failed.length, 1);
  assert.match(failed[0].params[3], /Kyverno policy blocked deployment: require-run-as-non-root/);
  const evidence = c.queries.find(q => q.sql.includes("SET policy_validation"));
  assert.ok(evidence, "policy validation evidence stored");
  const stored = JSON.parse(evidence.params[0]);
  assert.equal(stored.passed, false);
  assert.equal(stored.blockedByPolicy, true);
  assert.deepEqual(stored.violations.map(v => v.policy), ["require-run-as-non-root"]);
  assert.equal(evidence.params[1], 801);
  assert.equal(labels.includes("kubectl apply"), false);
  assert.equal(history(c.queries, "SUCCESS").length, 0);
});

test("RBAC and server dry-run run before apply and passing evidence is stored (FE-3/FE-4)", async () => {
  const labels = [];
  const c = setup({ runCmd: async label => { labels.push(label); return label === "kubectl server dry-run" ? "deployment.apps/demo created (server dry run)" : undefined; } });
  await c.deployProject(4, 9, { runCmd: c.runCmd });
  const order = ["kubectl security dry-run", "kubectl apply rbac", "kubectl server dry-run", "kubectl apply"].map(l => labels.indexOf(l));
  assert.ok(order.every(i => i >= 0) && order.every((v, i) => i === 0 || v > order[i - 1]), `unexpected order ${labels.join(", ")}`);
  const evidence = c.queries.find(q => q.sql.includes("SET policy_validation"));
  assert.equal(JSON.parse(evidence.params[0]).passed, true);
  assert.equal(history(c.queries, "SUCCESS").length, 1);
});

test("missing policy_validation column does not fail a successful deployment", async () => {
  const c = setup({ runCmd: async () => undefined });
  const db = require.cache[require.resolve("../db")].exports;
  const original = db.query;
  db.query = async (sql, params) => { if (sql.includes("SET policy_validation")) throw new Error('column "policy_validation" does not exist'); return original(sql, params); };
  const result = await c.deployProject(4, 9, { runCmd: c.runCmd });
  assert.equal(result.namespace, "cloudsentinel-p-4");
});

test("CrashLoopBackOff is included in rollout failure history", async () => {
  const c = setup({ runCmd: async label => {
    if (label === "kubectl rollout status") throw new Error("rollout timed out");
    if (label === "kubectl get pods") return JSON.stringify({items:[{status:{containerStatuses:[{state:{waiting:{reason:"CrashLoopBackOff",message:"container repeatedly exited"}}}]}}]});
    return undefined;
  }});
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), /CrashLoopBackOff/);
  const failed = history(c.queries, "FAILED");
  assert.equal(failed.length, 1);
  assert.match(failed[0].params[3], /CrashLoopBackOff/);
  assert.equal(history(c.queries, "SUCCESS").length, 0);
});

test("all namespaced deployment commands target the trusted project namespace", async () => {
  const calls = [];
  const c = setup({ runCmd: async (label, command, args) => { calls.push({label,command,args}); return undefined; } });
  const result = await c.deployProject(4, 9, { runCmd: c.runCmd });
  assert.equal(result.namespace, "cloudsentinel-p-4");
  const requiredLabels = ["kubectl security dry-run","kubectl apply rbac","kubectl server dry-run","kubectl apply","kubectl rollout restart","kubectl rollout status","kubectl get deployment","kubectl get service"];
  for (const label of requiredLabels) {
    const call = calls.find(entry => entry.label === label);
    assert.ok(call, `missing ${label}`);
    assert.ok(call.args.includes("--namespace"), `${label} missing explicit namespace`);
    assert.ok(call.args.includes("cloudsentinel-p-4"), `${label} targets wrong namespace`);
  }
});

test("namespace lookup failure records deployment failure before clone or apply", async () => {
  let cloneCalled = false;
  const c = setup({ gitClone:async()=>{ cloneCalled=true; }, runCmd: async label => { if (label === "kubectl get namespace") throw new Error("API server unavailable"); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd:c.runCmd }), /API server unavailable/);
  assert.equal(cloneCalled, false);
  assert.equal(history(c.queries,"FAILED").length,1);
  assert.equal(history(c.queries,"SUCCESS").length,0);
});

test("rollout pod diagnostics stay inside the trusted project namespace", async () => {
  let podArgs;
  const c = setup({ runCmd: async (label, _command, args) => {
    if (label === "kubectl rollout status") throw new Error("timed out");
    if (label === "kubectl get pods") { podArgs = args; return JSON.stringify({items:[]}); }
    return undefined;
  }});
  await assert.rejects(c.deployProject(4, 9, {runCmd:c.runCmd}), /timed out/);
  assert.ok(podArgs.includes("--namespace"));
  assert.ok(podArgs.includes("cloudsentinel-p-4"));
});

test("direct NodePort discovery uses Minikube IP and never invokes minikube service", async () => {
  const calls = [];
  const c = setup({ runCmd: async (label, command, args) => { calls.push({label, command, args}); return undefined; } });
  const result = await c.deployProject(4, 9, { runCmd: c.runCmd });
  assert.equal(result.stagingUrl, "http://192.168.49.2:30123");
  assert.ok(calls.some(call => call.label === "minikube ip" && JSON.stringify(call.args) === JSON.stringify(["-p", "minikube", "ip"])), "explicit Minikube profile");
  assert.equal(calls.some(call => call.label === "minikube service url"), false);
});

test("service from another namespace cannot create a staging URL", async () => {
  const c = setup({ runCmd: async label => label === "kubectl get service"
    ? JSON.stringify({metadata:{name:"demo",namespace:"cloudsentinel-p-25"},spec:{type:"NodePort",ports:[{nodePort:30123}]}})
    : undefined });
  await assert.rejects(c.deployProject(4, 9, {runCmd:c.runCmd}), /not a valid NodePort service/);
  assert.equal(history(c.queries, "SUCCESS").length, 0);
});

test("invalid NodePort stops discovery before Minikube IP lookup", async () => {
  const labels = [];
  const c = setup({ runCmd: async label => {
    labels.push(label);
    if (label === "kubectl get service") return JSON.stringify({metadata:{name:"demo",namespace:"cloudsentinel-p-4"},spec:{type:"NodePort",ports:[{}]}});
    return undefined;
  }});
  await assert.rejects(c.deployProject(4, 9, {runCmd:c.runCmd}), /not a valid NodePort service/);
  assert.equal(labels.includes("minikube ip"), false);
});

test("Minikube IP command failure records FAILED and no SUCCESS", async () => {
  const c = setup({ runCmd: async label => {
    if (label === "minikube ip") throw new Error("profile unavailable");
    return undefined;
  }});
  await assert.rejects(c.deployProject(4, 9, {runCmd:c.runCmd}), /Unable to discover Minikube IP/);
  assert.equal(history(c.queries, "FAILED").length, 1);
  assert.equal(history(c.queries, "SUCCESS").length, 0);
});

test("deployment logging redacts authenticated clone URLs", async () => {
  const fakeToken = "ghp_FAKE_TOKEN_FOR_REGRESSION_ONLY";
  const cloneUrl = `https://x-access-token:${fakeToken}@github.com/example/private-repo.git`;
  const c = setup({ cloneUrl: () => cloneUrl });
  const originalLog = console.log;
  const logs = [];
  console.log = (...args) => logs.push(args.join(" "));
  try {
    await c.deployProject(4, 9, { runCmd: c.runCmd });
  } finally {
    console.log = originalLog;
  }
  const output = logs.join("\n");
  assert.equal(output.includes(fakeToken), false);
  assert.match(output, /Cloning https:\/\/\*\*\*@github\.com\/example\/private-repo\.git/);
});

test("generated HTML Dockerfile pins patched nginx Alpine while retaining non-root port 8080 hardening", () => {
  const { generateDockerfileContent } = require(deploymentPath);
  const dockerfile = generateDockerfileContent("unknown", "/tmp/project");
  assert.match(dockerfile, /^FROM nginx:1.30.5-alpine3.24@sha256:0985e772fb9f729e6fa0980da05fca5d9c468e870eed43071545afa9d2e27d94/m);
  assert.match(dockerfile, /adduser -D -u 10001/);
  assert.match(dockerfile, /EXPOSE 8080/);
  assert.match(dockerfile, /USER 10001:10001/);
  assert.match(dockerfile, /listen 8080/);
});

// Rolling update (observed in the e2e run, execution 117): the old ReplicaSet's pod is still Running and ready while
// it terminates. Only pods of the deployment's current ReplicaSet may be checked.
// loaded lazily: requiring deployment.js at file load would cache it with the real db before setup() mocks it
const currentPodTemplateHash = (...a) => require(deploymentPath).currentPodTemplateHash(...a);
const selectCurrentPod = (...a) => require(deploymentPath).selectCurrentPod(...a);
const IMG = "cloudsentinel-p4:run-2-attempt-1-new";
const pod = (hash, image, extra = {}) => ({ metadata: { labels: { app: "demo", "pod-template-hash": hash }, ...extra }, spec: { containers: [{ name: "demo", image }] }, status: { phase: "Running", containerStatuses: [{ name: "demo", ready: true, imageID: "docker://sha256:x" }] } });
const dep = { metadata: { uid: "u1", annotations: { "deployment.kubernetes.io/revision": "8" } } };
const rs = (hash, rev, uid = "u1") => ({ metadata: { labels: { "pod-template-hash": hash }, annotations: { "deployment.kubernetes.io/revision": rev }, ownerReferences: [{ kind: "Deployment", uid }] } });

test("rolling update: the current ReplicaSet's hash is chosen, not the old one", () => {
  assert.equal(currentPodTemplateHash(dep, { items: [rs("old111", "7"), rs("new222", "8"), rs("other3", "8", "someone-else")] }, "demo"), "new222");
});

test("rolling update: a terminating old pod listed first is never selected", () => {
  const old = pod("old111", "cloudsentinel-p4:run-1-attempt-1-old", { deletionTimestamp: "2026-11-25T21:01:00Z" });
  const fresh = pod("new222", IMG);
  assert.equal(selectCurrentPod({ items: [old, fresh] }, "demo", "new222", IMG), fresh);
  // same hash but being deleted: ignored, so with nothing else ready the check fails closed
  assert.throws(() => selectCurrentPod({ items: [pod("new222", IMG, { deletionTimestamp: "x" })] }, "demo", "new222", IMG), /No ready pod/);
});

test("every ready current pod must run the expected image; no unique current ReplicaSet fails closed", () => {
  assert.throws(() => selectCurrentPod({ items: [pod("new222", IMG), pod("new222", "cloudsentinel-p4:stale")] }, "demo", "new222", IMG), /does not reference expected image/);
  assert.throws(() => currentPodTemplateHash(dep, { items: [rs("old111", "7")] }, "demo"), /no unique current ReplicaSet/);
  assert.throws(() => currentPodTemplateHash({ metadata: { uid: "u1" } }, { items: [] }, "demo"), /no current revision/);
});

test("deploy selects pods by the current pod-template-hash during a rolling update", async () => {
  const calls = [];
  const c = setup({ runCmd: async (label, command, args) => {
    calls.push({ label, args });
    // a selector-ignoring API answer: old terminating pod first, new pod second
    if (label === "kubectl get deployed pods") return JSON.stringify({ items: [
      { metadata: { labels: { app: "demo", "pod-template-hash": "oldhash5" }, deletionTimestamp: "2026-11-25T21:01:00Z" }, spec: { containers: [{ name: "demo", image: "cloudsentinel-p4:old" }] }, status: { phase: "Running", containerStatuses: [{ name: "demo", ready: true, imageID: "docker://sha256:old" }] } },
      { metadata: { labels: { app: "demo", "pod-template-hash": "newhash7" } }, spec: { containers: [{ name: "demo", image: "cloudsentinel-p4:manual-attempt-1-loyw3v28-abcdef123456" }] }, status: { phase: "Running", containerStatuses: [{ name: "demo", ready: true, imageID: "docker://sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }] } }] });
    return undefined;
  } });
  const r = await c.deployProject(4, 9, { runCmd: c.runCmd });
  assert.equal(r.stagingUrl, "http://192.168.49.2:30123");
  const podsCall = calls.find(x => x.label === "kubectl get deployed pods");
  assert.ok(podsCall.args.includes("app=demo,pod-template-hash=newhash7"), podsCall.args.join(" "));
  assert.equal(history(c.queries, "SUCCESS").length, 1);
});

// ---- NEEDS FIX: the repository's own files (services/fileValidation.js, fixtures in test/fixtures/needs-fix) ----
const FIX = path.join(__dirname, "fixtures", "needs-fix");
const cloneFixture = (name, extra = {}) => async (_u, d) => { fs.cpSync(path.join(FIX, name), d, { recursive: true }); for (const [f, text] of Object.entries(extra)) fs.writeFileSync(path.join(d, f), text); };
const DOCKER_PARSE_ERROR = "docker build failed (exit 1): Dockerfile:1\n--------------------\n   1 | >>> FORM python:3.11-slim\n--------------------\nERROR: failed to build: failed to solve: dockerfile parse error on line 1: unknown instruction: FORM (did you mean FROM?)";
const YAML_ERROR = "kubectl security dry-run failed (exit 1): error parsing k8s/deployment.yaml: error converting YAML to JSON: yaml: line 17: did not find expected '-' indicator";
const TF_INVALID = JSON.stringify({ valid: false, diagnostics: [{ severity: "error", summary: "Unsupported argument", detail: "An argument named \"valeu\" is not expected here. Did you mean \"value\"?", range: { filename: "main.tf", start: { line: 6 } } }] });
const tf = valid => ({ run: async (_bin, args) => (args[0] === "init" ? { code: 0, stdout: "", stderr: "" } : { code: valid ? 0 : 1, stdout: valid ? JSON.stringify({ valid: true, diagnostics: [] }) : TF_INVALID, stderr: "" }) });
const needsFix = check => error => { assert.equal(error.code, "NEEDS_FIX"); assert.equal(error.nonRetryable, true); check(error.problems); return true; };

test("NEEDS FIX: the repository's broken Dockerfile stops before the image is used, with file, line, error and hint", async () => {
  const labels = [];
  const c = setup({ gitClone: cloneFixture("broken-dockerfile"), runCmd: async label => { labels.push(label); if (label === "docker build") throw new Error(DOCKER_PARSE_ERROR); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), needsFix(p => {
    assert.equal(p.length, 1);
    assert.deepEqual([p[0].kind, p[0].file, p[0].line], ["dockerfile", "Dockerfile", 1]);
    assert.match(p[0].error, /unknown instruction: FORM/); assert.match(p[0].hint, /"FORM" is not a Dockerfile instruction/);
  }));
  for (const step of ["docker image inspect", "trivy image scan", "minikube image load", "kubectl apply"]) assert.equal(labels.includes(step), false, step);
  assert.equal(history(c.queries, "FAILED").length, 1);
});

test("a generated Dockerfile that fails to build is an ordinary failure, never NEEDS FIX", async () => {
  const c = setup({ runCmd: async label => { if (label === "docker build") throw new Error("docker build failed (exit 1): ERROR: process \"/bin/sh -c npm ci\" did not complete successfully: exit code: 1"); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), error => { assert.notEqual(error.code, "NEEDS_FIX"); return true; });
});

test("an infrastructure error while building the user's Dockerfile is not NEEDS FIX", async () => {
  const c = setup({ gitClone: cloneFixture("broken-dockerfile"), runCmd: async label => { if (label === "docker build") throw new Error("docker build failed (exit 1): Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), error => { assert.notEqual(error.code, "NEEDS_FIX"); assert.match(error.message, /Docker daemon/); return true; });
});

test("NEEDS FIX: the repository's broken Kubernetes manifest (client dry-run), file and line from kubectl", async () => {
  const labels = [];
  const c = setup({ gitClone: cloneFixture("broken-manifest"), runCmd: async label => { labels.push(label); if (label === "kubectl security dry-run") throw new Error(YAML_ERROR); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), needsFix(p => {
    assert.deepEqual([p[0].kind, p[0].file, p[0].line], ["manifest", "k8s/deployment.yaml", 17]);
    assert.match(p[0].hint, /indentation/);
  }));
  assert.equal(labels.includes("minikube image load"), false); assert.equal(labels.includes("kubectl server dry-run"), false);
});

test("NEEDS FIX: a Kyverno denial of the repository's own manifests names the rule, the file and the line", async () => {
  const labels = [];
  const c = setup({ gitClone: cloneFixture("clean"), runCmd: async label => { labels.push(label); if (label === "kubectl server dry-run") throw new Error(KYVERNO_DENIAL); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd, terraform: tf(true) }), needsFix(p => {
    assert.deepEqual([p[0].kind, p[0].file, p[0].line], ["kyverno", "k8s/deployment.yaml", 4]);
    assert.match(p[0].error, /require-run-as-non-root/); assert.match(p[0].hint, /runAsNonRoot: true/);
  }));
  assert.equal(labels.includes("kubectl apply"), false);
});

test("NEEDS FIX: broken Terraform (terraform validate) is reported together with a broken Dockerfile", async () => {
  const c = setup({ gitClone: cloneFixture("broken-terraform", { Dockerfile: "FORM python:3.11-slim\n" }), runCmd: async label => { if (label === "docker build") throw new Error(DOCKER_PARSE_ERROR); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd, terraform: tf(false) }), needsFix(p => {
    assert.deepEqual(p.map(x => [x.kind, x.file, x.line]), [["terraform", "main.tf", 6], ["dockerfile", "Dockerfile", 1]]);
    assert.match(p[0].error, /Unsupported argument/);
  }));
});

test("the repository's own valid files are used and recorded as existing on the run", async () => {
  const c = setup({ gitClone: cloneFixture("clean"), query: sql => (sql.includes("SELECT id FROM pipeline_executions") ? { rows: [{ id: 55 }] } : null) });
  const labels = [];
  const runCmd = async (...a) => { labels.push(a[0]); return c.runCmd(...a); };
  // The mocked cluster reports the image of a manual run, so a run-bound deploy stops at the final image check:
  // well after validation, build, Kyverno dry-run and apply, which is what this test needs.
  await assert.rejects(c.deployProject(4, 9, { runCmd, executionId: 55, terraform: tf(true) }), /instead of current image/);
  for (const step of ["docker build", "kubectl security dry-run", "kubectl server dry-run", "kubectl apply"]) assert.ok(labels.includes(step), step);
  const manual = setup({ gitClone: cloneFixture("clean") });
  const r = await manual.deployProject(4, 9, { runCmd: manual.runCmd, terraform: tf(true) });
  assert.equal(r.dockerfileSource, "existing"); assert.equal(r.manifestSource, "existing");
  const recorded = c.queries.find(q => q.sql.includes("SET file_sources"));
  assert.deepEqual(JSON.parse(recorded.params[0]), { dockerfile: "existing", manifests: "existing", terraform: "existing" });
  assert.deepEqual(recorded.params.slice(1), [55, 4]);
});

test("missing files are generated and recorded as generated (Terraform: none for a project without EKS)", async () => {
  const c = setup({ gitClone: cloneFixture("broken-terraform", {}), query: sql => (sql.includes("SELECT id FROM pipeline_executions") ? { rows: [{ id: 56 }] } : null) });
  await c.deployProject(4, 9, { runCmd: c.runCmd, executionId: 56, terraform: tf(true) }).catch(() => {});
  assert.deepEqual(JSON.parse(c.queries.find(q => q.sql.includes("SET file_sources")).params[0]), { dockerfile: "generated", manifests: "generated", terraform: "existing" });
  const plain = setup({ query: sql => (sql.includes("SELECT id FROM pipeline_executions") ? { rows: [{ id: 57 }] } : null) });
  await plain.deployProject(4, 9, { runCmd: plain.runCmd, executionId: 57 }).catch(() => {});
  assert.deepEqual(JSON.parse(plain.queries.find(q => q.sql.includes("SET file_sources")).params[0]), { dockerfile: "generated", manifests: "generated", terraform: "none" });
});

// Explicit DAST cluster targeting (services/kubeTargets.js): the early check runs before any cluster step, and every
// kubectl / minikube call names the target, whatever the current context is.
test("DAST test cluster missing: fails before any cluster step with a clear, non-retryable error", async () => {
  const labels = [];
  const c = setup({ runCmd: async label => { labels.push(label); return label === "kubectl config get-contexts" ? "eks-cloudsentinel\n" : undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), error => error.nonRetryable === true && error.code === "DAST_CLUSTER_CONTEXT_MISSING"
    && /^DAST test cluster 'minikube' is not reachable: there is no kubectl context named 'minikube'/.test(error.message));
  assert.deepEqual(labels.filter(l => /^(kubectl|minikube)/.test(l)), ["kubectl config get-contexts"]);
});

test("DAST test cluster does not answer: clear message from kubectl --context minikube get ns", async () => {
  const c = setup({ runCmd: async label => { if (label === "kubectl get ns") throw new Error("kubectl get ns failed (exit 1): You must be logged in to the server (Unauthorized)"); return undefined; } });
  await assert.rejects(c.deployProject(4, 9, { runCmd: c.runCmd }), error => error.code === "DAST_CLUSTER_UNREACHABLE" && error.nonRetryable === true
    && /DAST test cluster 'minikube' is not reachable: "kubectl --context minikube get ns" failed/.test(error.message));
});

test("every kubectl and minikube call of the test environment names the DAST target (DAST_KUBE_CONTEXT configurable)", async () => {
  const calls = [];
  const c = setup({ runCmd: async (label, cmd, args) => { calls.push({ label, cmd, args }); return label === "kubectl config get-contexts" ? "eks-cloudsentinel\ndast-ctx\n" : undefined; } });
  const r = await c.deployProject(4, 9, { runCmd: c.runCmd, env: { DAST_KUBE_CONTEXT: "dast-ctx" } });
  assert.equal(r.stagingUrl, "http://192.168.49.2:30123");
  const kube = calls.filter(x => x.cmd === "kubectl" && x.args[0] !== "config");
  const mk = calls.filter(x => x.cmd === "minikube");
  assert.ok(kube.length >= 8 && mk.length >= 2);
  assert.ok(kube.every(x => x.args[0] === "--context" && x.args[1] === "dast-ctx"), kube.filter(x => x.args[1] !== "dast-ctx").map(x => x.label).join(", "));
  assert.ok(mk.every(x => x.args[0] === "-p" && x.args[1] === "dast-ctx"));
  assert.ok(!calls.some(x => x.args.includes("use-context")));
});

