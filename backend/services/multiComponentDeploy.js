'use strict';
// Multi-component projects (docs/three-tier.md): a repository whose frontend and backend live in their own folders
// (frontend/ nginx + static files, backend/ Express or Python) is deployed as two components instead of one image
// built from the repository root. Single-image repositories never reach this module (see detect()).
//
//   detect            two components, both in sub-folders, no Dockerfile at the root, classified three-tier
//   build             one image per component, the component's own folder as build context
//   Trivy image gate  runs on EVERY image; any blocked or failed scan fails the run (all scans are recorded first)
//   Minikube          backend ClusterIP, frontend NodePort; BACKEND_URL = http://<backend service>:<backend port>
//   result            stagingUrl = the frontend (DAST scans it; it reaches the API through its /api/ proxy)
//
// The same component files (generated Dockerfile when a folder has none, generated manifests) are written into the
// IaC scan checkout by materializeComponents(), so the IaC stage scans what the Deploy stage uses.
const fs = require('node:fs');
const path = require('node:path');

const sleep = ms => new Promise(r => setTimeout(r, ms));

// -> { classification } when the checkout is a multi-component repository, otherwise null (single-image path).
async function detect(repoDir) {
  if (fs.existsSync(path.join(repoDir, 'Dockerfile'))) return null; // a root Dockerfile always means one image, as before
  const W = require('./eksWorkload');
  let classification;
  try { classification = W.classify(await W.localSource(repoDir)); } catch { return null; }
  const comps = classification.components || [];
  if (classification.result !== 'CONTAINER' || classification.architecture !== 'three-tier' || comps.length !== 2) return null;
  if (comps.some(c => !c.dir || !['frontend', 'backend'].includes(c.name))) return null; // both components in sub-folders
  return { classification };
}

function componentDir(repoDir, c) {
  const abs = path.resolve(repoDir, c.dir);
  if (abs === path.resolve(repoDir) || !abs.startsWith(path.resolve(repoDir) + path.sep)) throw new Error(`Invalid component folder for ${c.name}`);
  return abs;
}

// Dockerfile of a component without one (Node.js / Python), generated from its own folder.
function ensureDockerfile(repoDir, c, generate, detectStack) {
  const dir = componentDir(repoDir, c);
  const file = path.join(dir, 'Dockerfile');
  if (fs.existsSync(file)) return 'existing';
  const stack = detectStack(dir);
  if (stack === 'unknown') throw new Error(`${c.dir}: no Dockerfile and no Node.js or Python manifest to generate one from`);
  fs.writeFileSync(file, generate(stack, dir), 'utf8');
  return 'generated';
}

// Deployment + Service of each component. `imageOf(c)` is the image reference. Backend: ClusterIP on its own port;
// frontend: NodePort, BACKEND_URL / BACKEND_HOST / BACKEND_PORT set on the container (the Minikube path only allows
// Deployment and Service objects), nginx templates supported (conf.d writable) on the read-only root filesystem.
function specsFor(classification, { projectId, namespace, imageOf, generateK8sManifests }) {
  const backend = classification.components.find(c => c.name === 'backend');
  return classification.components.map(c => {
    const appName = `p${projectId}-${c.name}`;
    const isFront = c.name === 'frontend';
    const host = `p${projectId}-backend.${namespace}.svc.cluster.local`;
    const m = generateK8sManifests(appName, imageOf(c), c.port, c.stack, namespace, {
      serviceType: isFront ? 'NodePort' : 'ClusterIP',
      healthPath: c.healthPath || '/',
      ...(isFront ? { extraEnv: [{ name: 'BACKEND_URL', value: `http://${host}:${backend.port}` }, { name: 'BACKEND_HOST', value: host }, { name: 'BACKEND_PORT', value: String(backend.port) }], ...(c.nginxTemplates ? { nginxTemplates: true } : {}) } : { servicePort: c.port }),
    });
    return { c, appName: m.safeAppName, deployment: m.deployment, service: m.service };
  });
}

// IaC stage: put the files the Deploy stage would generate into the scanned checkout. Returns the file sources, or
// null when the checkout is not a multi-component repository.
async function materializeComponents(repoDir, { projectId, generateDockerfileContent, detectStack, generateK8sManifests, getProjectNamespace }) {
  const found = await detect(repoDir);
  if (!found) return null;
  const { classification } = found;
  let generated = false;
  for (const c of classification.components) if (ensureDockerfile(repoDir, c, generateDockerfileContent, detectStack) === 'generated') generated = true;
  const namespace = getProjectNamespace(projectId);
  for (const s of specsFor(classification, { projectId, namespace, imageOf: c => `cloudsentinel-p${projectId}-${c.name}:scan`, generateK8sManifests })) {
    const dir = path.join(repoDir, 'k8s-generated', s.c.name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'deployment.yaml'), s.deployment, 'utf8');
    fs.writeFileSync(path.join(dir, 'service.yaml'), s.service, 'utf8');
  }
  return { dockerfile: generated ? 'generated' : 'existing', manifests: 'generated' };
}

// The Deploy stage for a multi-component repository. `ctx` carries what deployProject already holds so that failures,
// cleanup and the failure record stay in deployProject.
async function deployComponents(ctx) {
  const { pool, execute, http, cloneDir, repoDir = cloneDir, project, namespace, imageIdentity, pipelineExecutionId, projectId, userId, classification,
    sourceCommit, found, helpers } = ctx;
  const { generateDockerfileContent, detectStack, generateK8sManifests, currentPodTemplateHash, selectCurrentPod, recordPolicyValidation,
    kubernetesSecurity, scanContainerImage, serverDryRun, ensureProjectRbac, fileValidation } = helpers;
  const imageOf = c => `${imageIdentity.repository}-${c.name}:${imageIdentity.tag}`;
  // Backend first: the frontend's nginx resolves the backend Service name when it starts.
  const comps = [...classification.components].sort((a, b) => (b.name === 'backend') - (a.name === 'backend'));
  console.log(`[deploy] Multi-component project: ${comps.map(c => `${c.name} (${c.dir}, port ${c.port})`).join(', ')}`);

  // 1. Dockerfiles: the repository's own, or generated from the component's folder
  const dockerSources = {};
  for (const c of comps) dockerSources[c.name] = ensureDockerfile(repoDir, c, generateDockerfileContent, detectStack);
  const dockerfileSource = Object.values(dockerSources).every(v => v === 'existing') ? 'existing' : 'generated';
  const manifestSource = 'generated';
  const fileSources = { dockerfile: dockerfileSource, manifests: manifestSource, terraform: found.terraform === 'existing' ? 'existing' : project.promote_target === 'eks' ? 'generated' : 'none' };
  if (pipelineExecutionId !== null) {
    await pool.query('UPDATE pipeline_executions SET file_sources = $1 WHERE id = $2 AND project_id = $3', [JSON.stringify(fileSources), pipelineExecutionId, projectId])
      .catch(e => console.warn(`[deploy] file sources not stored (apply migration 030): ${e.message}`));
  }

  // 2. Manifests, validated structurally before anything uses the images
  const specs = specsFor(classification, { projectId, namespace, imageOf, generateK8sManifests });
  const byName = Object.fromEntries(specs.map(s => [s.c.name, s]));
  const problems = [];
  const rendered = {};
  for (const c of comps) {
    const s = byName[c.name];
    const dir = path.join(cloneDir, 'k8s-generated', c.name);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'deployment.yaml'), s.deployment, 'utf8');
    fs.writeFileSync(path.join(dir, 'service.yaml'), s.service, 'utf8');
    const out = await execute('kubectl security dry-run', 'kubectl', ['create', '--dry-run=client', '--namespace', namespace, '-f', dir, '-o', 'json'], cloneDir, 60000);
    rendered[c.name] = kubernetesSecurity.renderManifestWithImage(out, s.appName, namespace, imageOf(c));
  }

  // 3. Build one image per component from its own folder
  const built = {};
  for (const c of comps) {
    const ref = imageOf(c), dir = componentDir(repoDir, c);
    console.log(`[deploy] Building Docker image for ${c.name}: ${ref} (context ${c.dir}/)`);
    try {
      await execute('docker build', 'docker', ['build', '-t', ref, '.'], dir);
      built[c.name] = true;
    } catch (buildErr) {
      if (dockerSources[c.name] !== 'existing' || fileValidation.isInfra(buildErr.message)) throw buildErr;
      built[c.name] = false;
      const p = fileValidation.dockerProblem(buildErr.message, fs.readFileSync(path.join(dir, 'Dockerfile'), 'utf8'));
      problems.push({ ...p, file: `${c.dir}/Dockerfile` });
    }
  }
  if (problems.length) throw new fileValidation.NeedsFixError(problems);
  const renderedPaths = {};
  for (const c of comps) {
    renderedPaths[c.name] = path.join(cloneDir, `.cloudsentinel-rendered-${c.name}.json`);
    fs.writeFileSync(renderedPaths[c.name], rendered[c.name].renderedJson, 'utf8');
  }
  const localIds = {};
  for (const c of comps) {
    localIds[c.name] = await execute('docker image inspect', 'docker', ['image', 'inspect', '--format={{.Id}}', imageOf(c)], cloneDir, 30000);
    if (!/^sha256:[a-f0-9]{64}$/i.test(localIds[c.name])) throw new Error(`Docker did not return a valid local image ID for ${c.name}`);
  }

  // 4. Trivy image gate on EVERY image. All scans run and are recorded; the first blocked or failed scan fails the run.
  console.log('[deploy] Scanning every component image for OS-package vulnerabilities');
  const scans = {};
  let scanError = null;
  for (const c of comps) {
    try {
      scans[c.name] = await scanContainerImage({ pool, execute, cwd: componentDir(repoDir, c), projectId, pipelineExecutionId, deploymentAttempt: imageIdentity.attempt, imageTag: imageOf(c) });
    } catch (e) {
      if (!scanError) { scanError = e; scanError.component = c.name; }
    }
  }
  if (scanError) {
    scanError.message = `${scanError.component}: ${scanError.message}`;
    throw scanError;
  }

  // 5. Load into Minikube, RBAC, admission dry-run of every component, then apply
  for (const c of comps) await execute('minikube image load', 'minikube', ['image', 'load', imageOf(c)], cloneDir, 10 * 60 * 1000);
  await ensureProjectRbac(project.id, namespace, execute, cloneDir);
  console.log('[deploy] Validating manifests against admission policies (server dry-run)');
  const checks = [];
  let policyValidation = null;
  for (const c of comps) {
    try { checks.push({ component: c.name, ...(await serverDryRun(execute, namespace, renderedPaths[c.name], cloneDir)) }); }
    catch (e) {
      policyValidation = e.policyValidation ? { ...e.policyValidation, component: c.name } : null;
      e.policyValidation = policyValidation || undefined;
      throw e;
    }
  }
  policyValidation = { ...checks[0], passed: checks.every(x => x.passed), violations: checks.flatMap(x => x.violations || []), components: checks.map(x => x.component) };

  for (const c of comps) {
    const s = byName[c.name];
    await execute('kubectl apply', 'kubectl', ['apply', '--namespace', namespace, '-f', renderedPaths[c.name]], cloneDir, 5 * 60 * 1000);
    await execute('kubectl rollout restart', 'kubectl', ['rollout', 'restart', `deployment/${s.appName}`, '--namespace', namespace], cloneDir, 60000);
  }

  // 6. Wait for BOTH rollouts, then verify each against its own image
  const results = [];
  for (const c of comps) {
    const s = byName[c.name], app = s.appName, ref = imageOf(c);
    try {
      await execute('kubectl rollout status', 'kubectl', ['rollout', 'status', `deployment/${app}`, '--namespace', namespace, '--timeout=5m'], cloneDir, 6 * 60 * 1000);
    } catch (rolloutErr) {
      let diagnostic = '';
      try {
        const pods = JSON.parse(await execute('kubectl get pods', 'kubectl', ['get', 'pods', '--namespace', namespace, '-l', `app=${app}`, '-o', 'json'], cloneDir, 30000));
        const waiting = pods.items?.flatMap(p => p.status?.containerStatuses || []).map(x => x.state?.waiting).find(Boolean);
        diagnostic = waiting?.reason ? `${waiting.reason}${waiting.message ? `: ${waiting.message}` : ''}` : '';
      } catch { /* diagnostic only */ }
      throw new Error(`Kubernetes rollout failed for deployment ${app} (${c.name}): ${diagnostic || rolloutErr.message}`);
    }
    const deployment = JSON.parse(await execute('kubectl get deployment', 'kubectl', ['get', 'deployment', app, '--namespace', namespace, '-o', 'json'], cloneDir, 30000));
    kubernetesSecurity.validateDeploymentSecurity(deployment);
    const container = kubernetesSecurity.assertDeploymentImage(deployment, app, ref);
    const desired = deployment.spec?.replicas ?? 1, status = deployment.status || {};
    if (deployment.metadata?.name !== app || (status.observedGeneration ?? 0) < (deployment.metadata?.generation ?? 0) ||
        (status.updatedReplicas ?? 0) < desired || (status.readyReplicas ?? 0) < desired ||
        (status.availableReplicas ?? 0) < desired || (status.unavailableReplicas ?? 0) > 0) {
      throw new Error(`Deployment ${app} (${c.name}) is not ready (${status.readyReplicas ?? 0}/${desired} ready)`);
    }
    const hash = currentPodTemplateHash(deployment, JSON.parse(await execute('kubectl get replicasets', 'kubectl', ['get', 'replicasets', '--namespace', namespace, '-l', `app=${app}`, '-o', 'json'], cloneDir, 30000)), app);
    const pods = JSON.parse(await execute('kubectl get deployed pods', 'kubectl', ['get', 'pods', '--namespace', namespace, '-l', `app=${app},pod-template-hash=${hash}`, '-o', 'json'], cloneDir, 30000));
    const pod = selectCurrentPod(pods, container.name, hash, ref);
    const runningImageId = String((pod.status?.containerStatuses || []).find(x => x.name === container.name)?.imageID || '').trim();
    if (!runningImageId) throw new Error(`Running pod did not report an image ID for ${container.name}`);
    results.push({ name: c.name, appName: app, imageTag: ref, localImageId: localIds[c.name], runningImageId, port: c.port });
  }

  // 7. The frontend's NodePort is the staging URL
  const front = byName.frontend;
  const service = JSON.parse(await execute('kubectl get service', 'kubectl', ['get', 'service', front.appName, '--namespace', namespace, '-o', 'json'], cloneDir, 30000));
  const nodePort = service.spec?.ports?.[0]?.nodePort;
  if (service.metadata?.name !== front.appName || service.metadata?.namespace !== namespace || service.spec?.type !== 'NodePort' || !Number.isInteger(nodePort)) {
    throw new Error(`Service ${front.appName} is not a valid NodePort service`);
  }
  let minikubeIp;
  try { minikubeIp = String(await execute('minikube ip', 'minikube', ['ip'], cloneDir, 10000)).trim(); }
  catch (ipError) { throw new Error(`Unable to discover Minikube IP for service ${front.appName}: ${ipError.message}`); }
  if (!minikubeIp || /\s/.test(minikubeIp)) throw new Error(`Invalid Minikube IP for service ${front.appName}`);
  let parsedUrl;
  try { parsedUrl = new URL(`http://${minikubeIp}:${nodePort}`); } catch { throw new Error(`Invalid staging URL for service ${front.appName}`); }
  if (!['http:', 'https:'].includes(parsedUrl.protocol) || !parsedUrl.hostname) throw new Error(`Invalid staging URL for service ${front.appName}`);
  const stagingUrl = parsedUrl.toString().replace(/\/$/, '');

  const probe = `${stagingUrl}${classification.components.find(c => c.name === 'frontend').healthPath || '/'}`;
  let readinessError;
  for (let attempt = 1; attempt <= 10; attempt++) {
    try {
      const response = await http.get(probe, { timeout: 5000, validateStatus: code => code >= 200 && code < 400 });
      if (response.status >= 200 && response.status < 400) { readinessError = null; break; }
    } catch (err) { readinessError = err; }
    if (attempt < 10) await sleep(3000);
  }
  if (readinessError) throw new Error(`Staging URL ${stagingUrl} did not become ready: ${readinessError.message}`);
  console.log(`[deploy] Staging URL (frontend): ${stagingUrl}`);

  // 8. Record the deployment (one row; image_tag lists every component image, comma separated)
  const imageTag = comps.slice().reverse().map(imageOf).join(',');
  const record = await pool.query(
    `INSERT INTO deployment_history
     (project_id, pipeline_execution_id, deployment_attempt, status, deployed_at, staging_url, dockerfile_source, manifest_source, app_name, image_tag)
     VALUES ($1, $2, $3, 'SUCCESS', NOW(), $4, $5, $6, $7, $8) RETURNING id`,
    [projectId, pipelineExecutionId, imageIdentity.attempt, stagingUrl, dockerfileSource, manifestSource, front.appName, imageTag]
  );
  await recordPolicyValidation(record?.rows?.[0]?.id, policyValidation);
  await pool.query('UPDATE projects SET target_url = $1 WHERE id = $2 AND user_id = $3', [stagingUrl, projectId, userId]);

  const frontResult = results.find(r => r.name === 'frontend');
  return {
    stagingUrl, dockerfileSource, manifestSource, safeAppName: front.appName, namespace,
    imageTag, sourceCommit, localImageId: frontResult.localImageId, runningImageId: frontResult.runningImageId, imageScan: scans.frontend,
    components: results, imageIds: Object.fromEntries(results.map(r => [r.name, r.localImageId])), imageScans: scans,
    executionId: imageIdentity.executionId, attempt: imageIdentity.attempt,
  };
}

module.exports = { detect, deployComponents, materializeComponents, specsFor, ensureDockerfile };
