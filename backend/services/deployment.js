/**
 * backend/services/deployment.js
 *
 * Module 8: Automated Kubernetes deployment service.
 * Clones the project repo, auto-generates Dockerfile + K8s manifests if missing,
 * builds/loads the Docker image into Minikube, applies manifests, and returns the
 * live staging URL. Tracks whether files were auto-generated vs pre-existing.
 *
 * Supported auto-generation stacks: Node.js, Python, Java (Maven/Gradle).
 * Best-effort — not every project structure is guaranteed to build; stated limitation.
 */

const fs = require("fs");
const path = require("path");
const os = require("os");
const axios = require("axios");
const { spawn } = require("child_process");
const pool = require("../db");
const { redactGitCredentials, resolveCloneUrl, gitCloneAsync } = require("./gitHelper");
const { assertDeploymentImage, renderManifestWithImage, validateDeploymentSecurity } = require("./kubernetesSecurity");
const { ensureProjectNamespace, getProjectNamespace } = require("./kubernetesNamespace");
const { SERVICE_ACCOUNT, ensureProjectRbac } = require("./kubernetesRbac");
const { serverDryRun } = require("./kubernetesPolicy");
// Every kubectl / minikube call of the DAST test environment (and the IaC server dry-run) targets the Minikube
// cluster explicitly (--context DAST_KUBE_CONTEXT, -p DAST_MINIKUBE_PROFILE); the kubectl current context is never
// used or changed (services/kubeTargets.js).
const kubeTargets = require("./kubeTargets");
const { createImageIdentity } = require("./imageIdentity");
const { scanContainerImage } = require("./imageVulnerabilityScan");
const fileValidation = require("./fileValidation");

// ─── Constants ────────────────────────────────────────────────────────────────
const DEPLOY_TIMEOUT_MS = 20 * 60 * 1000; // 20 min per stage
const CLONE_BASE = process.env.CLONE_DIR || "/tmp/cloudsentinel-scans";

// Ensure ~/.local/bin is in PATH so minikube/kubectl installed there are found
const os_mod = require("os");
const LOCAL_BIN = os_mod.homedir() + "/.local/bin";
const deployEnv = () => ({
  ...process.env,
  PATH: LOCAL_BIN + ":" + (process.env.PATH || "/usr/local/bin:/usr/bin:/bin"),
});

// ─── Spawn helper ─────────────────────────────────────────────────────────────
function runCmd(label, cmd, args, cwd, timeoutMs = DEPLOY_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    console.log(`[deploy] ${label}: ${cmd} ${args.join(" ")}`);
    const proc = spawn(cmd, args, {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
      env: deployEnv(),
    });
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`${label} timed out after ${timeoutMs / 1000}s`));
    }, timeoutMs);
    let stdout = "";
    let stderr = "";
    proc.stdout.on("data", d => { stdout += d.toString(); });
    proc.stderr.on("data", d => { stderr += d.toString(); });
    proc.on("close", code => {
      clearTimeout(timer);
      if (code === 0) resolve(stdout.trim());
      else reject(new Error(`${label} failed (exit ${code}): ${stderr.trim() || stdout.trim()}`));
    });
  });
}

// ─── Stack Detection ─────────────────────────────────────────────────────────
function detectStack(repoDir) {
  if (fs.existsSync(path.join(repoDir, "package.json"))) return "node";
  if (fs.existsSync(path.join(repoDir, "requirements.txt"))) return "python";
  if (fs.existsSync(path.join(repoDir, "pom.xml"))) return "java-maven";
  if (
    fs.existsSync(path.join(repoDir, "build.gradle")) ||
    fs.existsSync(path.join(repoDir, "build.gradle.kts"))
  ) return "java-gradle";
  return "unknown";
}

// ─── Dockerfile Templates ─────────────────────────────────────────────────────
// Request logger preloaded into generated Node.js images (base64 so the Dockerfile needs no extra file).
const STDOUT_LOGGER = String.raw`'use strict';
// CloudSentinel: every container logs to stdout so Loki gets a stream (docs/auto-deploy.md, "Logs").
// One JSON line at start and one per HTTP request: method, path without the query string, status, duration.
const http = require('http');
const out = o => { try { process.stdout.write(JSON.stringify({ time: new Date().toISOString(), level: 'info', ...o }) + '\n'); } catch { /* never break the app */ } };
out({ msg: 'process started', pid: process.pid, node: process.version });
const emit = http.Server.prototype.emit;
http.Server.prototype.emit = function (event, req, res) {
  if (event === 'request' && res && typeof res.on === 'function') {
    const start = Date.now();
    res.on('finish', () => out({ msg: 'request', method: req.method, path: String(req.url || '').split('?')[0].slice(0, 200), status: res.statusCode, ms: Date.now() - start }));
  }
  return emit.apply(this, arguments);
};
`;
const STDOUT_LOGGER_B64 = Buffer.from(STDOUT_LOGGER).toString("base64");
function generateDockerfileContent(stack, repoDir) {
  if (stack === "node") {
    // Detect port from package.json start script or default 3000
    let port = 3000;
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, "package.json"), "utf8"));
      const startCmd = pkg.scripts?.start || "";
      const portMatch = startCmd.match(/PORT[= ]+(\d+)|--port[= ]+(\d+)/i);
      if (portMatch) port = parseInt(portMatch[1] || portMatch[2]);
    } catch {}
    // Runs as the image's built-in non-root "node" user (UID/GID 1000). NODE_OPTIONS preloads STDOUT_LOGGER (one JSON
    // line per request on stdout) so Loki gets a stream even when the app itself logs nothing.
    return `FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
RUN mkdir -p /opt/cloudsentinel && echo ${STDOUT_LOGGER_B64} | base64 -d > /opt/cloudsentinel/stdout-log.cjs && chmod 0444 /opt/cloudsentinel/stdout-log.cjs
COPY --chown=node:node . .
ENV NODE_ENV=production PORT=${port} NODE_OPTIONS=--require=/opt/cloudsentinel/stdout-log.cjs
EXPOSE ${port}
USER node
CMD ["npm", "start"]
`;
  }

  if (stack === "python") {
    return `FROM python:3.11-slim
RUN groupadd --gid 1000 app && useradd --uid 1000 --gid app --no-create-home app
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=1000:1000 . .
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
USER 1000:1000
CMD ["python", "app.py"]
`;
  }

  if (stack === "java-maven") {
    return `FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn dependency:go-offline -q
COPY src ./src
RUN mvn package -DskipTests -q

FROM eclipse-temurin:17-jre-alpine
RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app
WORKDIR /app
COPY --from=build --chown=10001:10001 /app/target/*.jar app.jar
EXPOSE 8080
USER 10001:10001
CMD ["java", "-jar", "app.jar"]
`;
  }

  if (stack === "java-gradle") {
    return `FROM gradle:8-jdk17-alpine AS build
WORKDIR /app
COPY build.gradle* settings.gradle* ./
COPY src ./src
RUN gradle bootJar --no-daemon -q

FROM eclipse-temurin:17-jre-alpine
RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app
WORKDIR /app
COPY --from=build --chown=10001:10001 /app/build/libs/*.jar app.jar
EXPOSE 8080
USER 10001:10001
CMD ["java", "-jar", "app.jar"]
`;
  }

  // Fallback - non-root static server on an unprivileged port.
  return `FROM nginx:1.30.5-alpine3.24@sha256:0985e772fb9f729e6fa0980da05fca5d9c468e870eed43071545afa9d2e27d94
RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app \
    && sed -i -E "s/listen[[:space:]]+80;/listen 8080;/" /etc/nginx/conf.d/default.conf \
    && chown -R 10001:10001 /usr/share/nginx/html /var/cache/nginx /var/run
COPY --chown=10001:10001 . /usr/share/nginx/html
EXPOSE 8080
USER 10001:10001
CMD ["nginx", "-g", "daemon off;"]
`;
}

// ─── Kubernetes Manifest Templates ────────────────────────────────────────────
function stackUid(stack) {
  return stack === "node" || stack === "python" ? 1000 : 10001;
}

// options.target === "eks" (used by services/eksManifests.js): ECR image with an explicit non-latest tag,
// IfNotPresent pulls, 2 replicas, the component's own IRSA service account, configuration from a ConfigMap and an
// External Secrets-managed Secret (as env vars and as a read-only mounted file), and a configurable Service type.
// Without options the Minikube output is unchanged.
function generateK8sManifests(projectName, imageTag, containerPort, stack = "unknown", namespace, options = {}) {
  if (!/^cloudsentinel-p-[1-9]\d*$/.test(namespace || "")) throw new Error("A valid CloudSentinel project namespace is required");
  const eks = options.target === "eks";
  if (eks) {
    const ecr = /^229032674007\.dkr\.ecr\.ap-south-1\.amazonaws\.com\/cloudsentinel\/p-[1-9]\d*-(app|frontend|backend):([A-Za-z0-9_][A-Za-z0-9._-]{0,127})$/.exec(imageTag || "");
    if (!ecr || ecr[2] === "latest") throw new Error("EKS images must come from the project ECR repository with an explicit, non-latest tag");
    if (!Number.isInteger(containerPort) || containerPort < 1024 || containerPort > 65535) throw new Error("EKS container ports must be 1024-65535");
    if (!/^p[1-9]\d*-(app|frontend|backend)$/.test(options.serviceAccountName || "")) throw new Error("A component service account is required");
  }
  // Multi-component projects (docs/three-tier.md): healthPath = readiness probe path, servicePort = Service port,
  // extraEnv = [{name, value}] set directly on the container (Minikube: only Deployment and Service are allowed),
  // nginxTemplates = the image renders /etc/nginx/templates at start, so conf.d must be writable.
  const healthPath = options.healthPath === undefined ? "/" : options.healthPath;
  if (!/^\/[A-Za-z0-9._~\/-]{0,100}$/.test(healthPath)) throw new Error("Invalid health path");
  const servicePort = options.servicePort === undefined ? 80 : options.servicePort;
  if (!Number.isInteger(servicePort) || servicePort < 1 || servicePort > 65535) throw new Error("Invalid service port");
  const extraEnv = (options.extraEnv || []).map(({ name, value }) => {
    if (!/^[A-Z][A-Z0-9_]{0,63}$/.test(name) || !/^[A-Za-z0-9.:\/_-]{1,200}$/.test(String(value))) throw new Error("Invalid environment variable");
    return `
            - name: ${name}
              value: ${JSON.stringify(String(value))}`;
  }).join("");
  const safeAppName = projectName.toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 50);
  // UID matches the generated Dockerfile: 1000 for node/python, 10001 for java/static images (EKS images: 10001).
  const uid = eks ? 10001 : stackUid(stack);
  const owner = `project-${namespace.slice("cloudsentinel-p-".length)}`;
  const nginx = stack === "unknown" || stack === "static";
  const confD = options.nginxTemplates === true;
  const nginxMounts = nginx ? `
            - name: nginx-cache
              mountPath: /var/cache/nginx
            - name: nginx-run
              mountPath: /var/run` + (confD ? `
            - name: nginx-conf-d
              mountPath: /etc/nginx/conf.d` : "") : "";
  const nginxVolumes = nginx ? `
        - name: nginx-cache
          emptyDir: {}
        - name: nginx-run
          emptyDir: {}` + (confD ? `
        - name: nginx-conf-d
          emptyDir: {}` : "") : "";
  const secrets = eks ? (options.secrets || []) : [];
  for (const s of secrets) if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(s)) throw new Error("Invalid secret name");
  const envFrom = eks ? `
          envFrom:
            - configMapRef:
                name: ${safeAppName}-config${secrets.map(s => `
            - secretRef:
                name: ${s}`).join("")}` : "";
  const secretMounts = secrets.map(s => `
            - name: ${s}
              mountPath: /var/run/secrets/cloudsentinel/${s}
              readOnly: true`).join("");
  const secretVolumes = secrets.map(s => `
        - name: ${s}
          secret:
            secretName: ${s}
            defaultMode: 0440`).join("");
  const serviceType = eks ? (options.serviceType || "ClusterIP") : (options.serviceType || "NodePort");
  if (!["ClusterIP", "LoadBalancer", "NodePort"].includes(serviceType)) throw new Error("Invalid service type");
  const serviceAnnotations = eks && serviceType === "LoadBalancer" ? `
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: nlb
    service.beta.kubernetes.io/aws-load-balancer-scheme: internet-facing` : "";

  const deployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${safeAppName}
  namespace: ${namespace}
  labels:
    app: ${safeAppName}
    owner: ${owner}
    managed-by: cloudsentinel
spec:
  replicas: ${eks ? 2 : 1}
  selector:
    matchLabels:
      app: ${safeAppName}
  template:
    metadata:
      labels:
        app: ${safeAppName}
        owner: ${owner}
        managed-by: cloudsentinel
    spec:
      serviceAccountName: ${eks ? options.serviceAccountName : SERVICE_ACCOUNT}
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: ${uid}
        runAsGroup: ${uid}
        fsGroup: ${uid}
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ${safeAppName}
          image: ${imageTag}
          imagePullPolicy: ${eks ? "IfNotPresent" : "Never"}
          # Logs go to stdout/stderr (collected by Loki): unbuffered Python output, gunicorn access and error logs.
          env:
            - name: PYTHONUNBUFFERED
              value: "1"
            - name: GUNICORN_CMD_ARGS
              value: "--access-logfile - --error-logfile -"${extraEnv}${envFrom}
          securityContext:
            runAsNonRoot: true${eks ? `
            runAsUser: ${uid}
            runAsGroup: ${uid}` : ""}
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          volumeMounts:
            - name: tmp
              mountPath: /tmp${nginxMounts}${secretMounts}
          ports:
            - containerPort: ${containerPort}
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
          readinessProbe:
            httpGet:
              path: ${healthPath}
              port: ${containerPort}
            initialDelaySeconds: 10
            periodSeconds: 5
            failureThreshold: 6
      volumes:
        - name: tmp
          emptyDir: {}${nginxVolumes}${secretVolumes}
`;


  const service = `apiVersion: v1
kind: Service
metadata:
  name: ${safeAppName}
  namespace: ${namespace}
  labels:
    app: ${safeAppName}
    owner: ${owner}
    managed-by: cloudsentinel${serviceAnnotations}
spec:
  selector:
    app: ${safeAppName}
  ports:
    - protocol: TCP
      port: ${servicePort}
      targetPort: ${containerPort}
  type: ${serviceType}
`;

  return { deployment, service, safeAppName };
}

// ─── Container port detection ─────────────────────────────────────────────────
function detectContainerPort(stack, repoDir) {
  if (stack === "node") {
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, "package.json"), "utf8"));
      const startCmd = pkg.scripts?.start || "";
      const portMatch = startCmd.match(/PORT[= ]+(\d+)|--port[= ]+(\d+)/i);
      if (portMatch) return parseInt(portMatch[1] || portMatch[2]);
    } catch {}
    return 3000;
  }
  if (stack === "python") return 8080;
  if (stack.startsWith("java")) return 8080;
  return 8080;
}

// ─── Find existing K8s manifests ──────────────────────────────────────────────
function findExistingManifests(repoDir) {
  const candidates = [
    path.join(repoDir, "k8s"),
    path.join(repoDir, "kubernetes"),
    path.join(repoDir, "deploy"),
    repoDir,
  ];
  for (const dir of candidates) {
    if (!fs.existsSync(dir)) continue;
    const files = fs.readdirSync(dir).filter(f =>
      (f.endsWith(".yaml") || f.endsWith(".yml")) &&
      (f.includes("deployment") || f.includes("service"))
    );
    if (files.length >= 1) return dir;
  }
  return null;
}

// Policy dry-run evidence is stored separately so a database without migration 021
// still records the deployment itself.
async function recordPolicyValidation(deploymentId, policyValidation) {
  if (!deploymentId || !policyValidation) return;
  try {
    await pool.query("UPDATE deployment_history SET policy_validation = $1 WHERE id = $2", [JSON.stringify(policyValidation), deploymentId]);
  } catch (error) {
    console.warn(`[deploy] Policy validation evidence not stored (apply migration 021): ${error.message}`);
  }
}

// ─── Main deploy function ─────────────────────────────────────────────────────
async function deployProject(projectId, userId, options = {}) {
  const execute = kubeTargets.dastRunner(options.runCmd || runCmd, options.env || process.env);
  let cloneDir = null;
  let generatedDir = null;
  let authorizedProject = false;
  let policyValidation = null;
  const pipelineExecutionId = options.executionId === undefined ? null : options.executionId;
  let pipelineContextValidated = pipelineExecutionId === null;

  try {
    if (!Number.isInteger(projectId) || !Number.isInteger(userId)) {
      throw new Error("A valid project and authenticated user are required for deployment");
    }

    // 1. Load only a project owned by the trusted authenticated user context.
    const projRes = await pool.query(
      "SELECT id, name, repo_url, github_token, is_private, to_jsonb(projects)->>'promote_target' AS promote_target FROM projects WHERE id = $1 AND user_id = $2",
      [projectId, userId]
    );
    if (!projRes.rows.length) throw new Error(`Project ${projectId} not found or not accessible`);
    const project = projRes.rows[0];
    authorizedProject = true;
    if (pipelineExecutionId !== null) {
      if (!Number.isInteger(pipelineExecutionId) || pipelineExecutionId <= 0) {
        throw new Error("A valid pipeline execution ID is required for a pipeline deployment");
      }
      const executionRes = await pool.query(
        "SELECT id FROM pipeline_executions WHERE id = $1 AND project_id = $2",
        [pipelineExecutionId, projectId]
      );
      if (!executionRes.rows.length) throw new Error("Pipeline execution does not belong to this project");
      pipelineContextValidated = true;
    }
    const projectName = project.name || `project-${projectId}`;
    // Fail early (no retry) when the DAST test cluster context is missing or does not answer, instead of a generic
    // "deploy failed after 2 attempts" from the first kubectl call.
    await kubeTargets.assertDastCluster(execute, undefined, options.env || process.env);
    const { namespace } = await ensureProjectNamespace(project.id, execute);
    const imageIdentity = (options.imageIdentityFactory || createImageIdentity)(project.id, {
      executionId: options.executionId,
      attempt: options.attempt ?? 1,
      now: options.now,
      nonce: options.nonce,
    });
    const imageTag = imageIdentity.imageReference;

    // 2. Clone repo
    const cloneBase = CLONE_BASE;
    if (!fs.existsSync(cloneBase)) fs.mkdirSync(cloneBase, { recursive: true });
    cloneDir = fs.mkdtempSync(path.join(cloneBase, `${projectId}-deploy-`));
    const cloneUrl = resolveCloneUrl(project);
    console.log(`[deploy] Cloning ${redactGitCredentials(cloneUrl)} into ${cloneDir}`);
    await gitCloneAsync(cloneUrl, cloneDir);
    const provenance=await require('./stageProvenance').prepare(pool,{projectId,executionId:pipelineExecutionId,userId},cloneDir);
    const sourceCommit = await execute("git source commit", "git", ["rev-parse", "HEAD"], cloneDir, 30000);
    if (!/^[a-f0-9]{40,64}$/i.test(sourceCommit)) throw new Error("Unable to determine the checked-out source commit");

    if(provenance?.artifact){
      // Static runtime uses only the previously scanned immutable files; no repository Dockerfile executes.
      fs.rmSync(cloneDir,{recursive:true,force:true});fs.mkdirSync(cloneDir,{mode:0o700});
      const manifest=require('./staticArtifact').materialize(provenance.artifact,path.join(cloneDir,'site'));
      fs.writeFileSync(path.join(cloneDir,'static.sha256'),manifest.files.map(f=>`${f.sha256}  ${f.path}`).join('\n')+'\n',{mode:0o600});
      const dockerfile=generateDockerfileContent('unknown',cloneDir).replace('COPY --chown=10001:10001 . /usr/share/nginx/html','RUN rm -rf /usr/share/nginx/html/*\nCOPY --chown=10001:10001 site/ /usr/share/nginx/html\nCOPY static.sha256 /opt/cloudsentinel-static.sha256\nRUN chmod 0444 /opt/cloudsentinel-static.sha256 && cd /usr/share/nginx/html && sha256sum -c /opt/cloudsentinel-static.sha256').replace('CMD ["nginx", "-g", "daemon off;"]','CMD '+JSON.stringify(['sh','-c','cd /usr/share/nginx/html && sha256sum -c /opt/cloudsentinel-static.sha256 && exec nginx -g "daemon off;"']));
      fs.writeFileSync(path.join(cloneDir,'Dockerfile'),dockerfile,{mode:0o600});
    }

    // Multi-component repository (frontend/ and backend/ folders, no Dockerfile at the root, classified three-tier):
    // one image per component built from its own folder, every image scanned, both deployed (docs/three-tier.md).
    // Repositories with a root Dockerfile, or without two component folders, never take this path.
    if (!provenance?.artifact) {
      const multi = require("./multiComponentDeploy");
      const layout = await multi.detect(cloneDir);
      if (layout) {
        return await multi.deployComponents({
          pool, execute, http: axios, cloneDir, project, namespace, imageIdentity, pipelineExecutionId, projectId, userId,
          classification: layout.classification, sourceCommit, found: fileValidation.detect(cloneDir),
          helpers: {
            generateDockerfileContent, detectStack, generateK8sManifests, currentPodTemplateHash, selectCurrentPod, recordPolicyValidation,
            kubernetesSecurity: { renderManifestWithImage, validateDeploymentSecurity, assertDeploymentImage },
            scanContainerImage, serverDryRun, ensureProjectRbac, fileValidation,
          },
        });
      }
    }

    // 3. Detect stack
    const stack = detectStack(cloneDir);
    console.log(`[deploy] Detected stack: ${stack}`);
    const containerPort = detectContainerPort(stack, cloneDir);

    // 4. Check for Dockerfile
    let dockerfileSource = provenance?.artifact ? "generated" : "existing";
    const dockerfilePath = path.join(cloneDir, "Dockerfile");
    if (!fs.existsSync(dockerfilePath)) {
      console.log(`[deploy] No Dockerfile found — auto-generating for stack: ${stack}`);
      const dockerfileContent = generateDockerfileContent(stack, cloneDir);
      fs.writeFileSync(dockerfilePath, dockerfileContent, "utf8");
      dockerfileSource = "generated";
    }

    // 5. Check for K8s manifests
    let manifestSource = "existing";
    let manifestDir = findExistingManifests(cloneDir);
    if (!manifestDir) {
      console.log(`[deploy] No K8s manifests found — auto-generating`);
      const { deployment, service, safeAppName } = generateK8sManifests(projectName, imageTag, containerPort, stack, namespace);
      generatedDir = path.join(cloneDir, "k8s-generated");
      fs.mkdirSync(generatedDir, { recursive: true });
      fs.writeFileSync(path.join(generatedDir, "deployment.yaml"), deployment, "utf8");
      fs.writeFileSync(path.join(generatedDir, "service.yaml"), service, "utf8");
      manifestDir = generatedDir;
      manifestSource = "generated";

      // Write safeAppName to a helper file for later service URL lookup
      fs.writeFileSync(path.join(generatedDir, ".appname"), safeAppName, "utf8");
    }

    // Record per file kind whether the repository's own file or a generated one is used (migration 030; a database
    // without it still deploys).
    const found = fileValidation.detect(cloneDir);
    const fileSources = { dockerfile: dockerfileSource, manifests: manifestSource, terraform: found.terraform === "existing" ? "existing" : project.promote_target === "eks" ? "generated" : "none" };
    if (pipelineExecutionId !== null) {
      await pool.query("UPDATE pipeline_executions SET file_sources = $1 WHERE id = $2 AND project_id = $3", [JSON.stringify(fileSources), pipelineExecutionId, projectId])
        .catch(e => console.warn(`[deploy] file sources not stored (apply migration 030): ${e.message}`));
    }
    // NEEDS FIX (services/fileValidation.js): problems in the user's OWN files are collected here; generated files
    // are never checked this way (their errors stay ordinary failures), and infrastructure errors are not collected.
    const problems = [];
    const ownManifestFiles = manifestSource === "existing" ? fs.readdirSync(manifestDir).filter(f => /\.ya?ml$/.test(f)).map(f => path.relative(cloneDir, path.join(manifestDir, f))) : [];
    if (fileSources.terraform === "existing") {
      const tf = await fileValidation.terraformValidate(cloneDir, found.terraformDirs, options.terraform || {});
      problems.push(...tf.problems);
      if (tf.reason) console.warn(`[deploy] terraform validate: ${tf.reason}`);
    }

    // Derive safeAppName from existing manifests or generated
    let safeAppName;
    const appNameFile = path.join(manifestDir, ".appname");
    if (fs.existsSync(appNameFile)) {
      safeAppName = fs.readFileSync(appNameFile, "utf8").trim();
    } else {
      safeAppName = projectName.toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 50);
    }

    // 6. Docker build
    console.log(`[deploy] Building Docker image: ${imageTag}`);
    let built = true;
    try {
      await execute("docker build", "docker", ["build", "-t", imageTag, "."], cloneDir);
    } catch (buildErr) {
      if (dockerfileSource !== "existing" || fileValidation.isInfra(buildErr.message)) throw buildErr;
      built = false;
      problems.push(fileValidation.dockerProblem(buildErr.message, fs.readFileSync(dockerfilePath, "utf8")));
    }

    // 6b. Validate the rendered resources structurally before anything else uses the image.
    let rendered = null;
    try {
      const dryRunResources = await execute(
        "kubectl security dry-run",
        "kubectl",
        ["create", "--dry-run=client", "--namespace", namespace, "-f", manifestDir, "-o", "json"],
        cloneDir,
        60000
      );
      rendered = renderManifestWithImage(dryRunResources, safeAppName, namespace, imageTag);
    } catch (manifestErr) {
      if (manifestSource !== "existing" || fileValidation.isInfra(manifestErr.message)) throw manifestErr;
      problems.push(...fileValidation.manifestProblems(manifestErr.message, { repoDir: cloneDir, files: ownManifestFiles }));
    }
    if (problems.length) throw new fileValidation.NeedsFixError(problems);
    if (!built) throw new Error("docker build failed");
    const renderedManifestPath = path.join(cloneDir, ".cloudsentinel-rendered.json");
    fs.writeFileSync(renderedManifestPath, rendered.renderedJson, "utf8");

    const localImageId = await execute("docker image inspect", "docker", ["image", "inspect", "--format={{.Id}}", imageTag], cloneDir, 30000);
    if (!/^sha256:[a-f0-9]{64}$/i.test(localImageId)) throw new Error("Docker did not return a valid local image ID");

    // 7. Scan the newly built immutable image before it is available to Kubernetes.
    // Scanner, parser, and persistence errors deliberately fail the deployment closed.
    console.log("[deploy] Scanning container image for OS-package vulnerabilities");
    const imageScan = await scanContainerImage({
      pool, execute, cwd: cloneDir, projectId, pipelineExecutionId,
      deploymentAttempt: imageIdentity.attempt, imageTag,
    });

    // 7. Load image into Minikube
    console.log(`[deploy] Loading image into Minikube`);
    await execute("minikube image load", "minikube", ["image", "load", imageTag], cloneDir, 10 * 60 * 1000);

    // 8b. Least-privilege namespace RBAC (FE-3), then admission policy validation (FE-4):
    // a server-side dry-run runs Kyverno; an Enforce-mode denial fails the stage (FE-5).
    await ensureProjectRbac(project.id, namespace, execute, cloneDir);
    console.log(`[deploy] Validating manifests against admission policies (server dry-run)`);
    try {
      policyValidation = await serverDryRun(execute, namespace, renderedManifestPath, cloneDir);
    } catch (policyErr) {
      policyValidation = policyErr.policyValidation || null;
      // The user's own manifests: a Kyverno denial or an invalid object is NEEDS FIX (file, line, rule, hint).
      if (manifestSource === "existing" && !fileValidation.isInfra(policyErr.message)) {
        const denial = policyErr.policyValidation;
        throw new fileValidation.NeedsFixError(denial?.blockedByPolicy
          ? fileValidation.kyvernoProblems({ resources: denial.resources, violations: denial.violations }, { repoDir: cloneDir, files: ownManifestFiles })
          : fileValidation.manifestProblems(policyErr.message, { repoDir: cloneDir, files: ownManifestFiles }));
      }
      throw policyErr;
    }

    console.log(`[deploy] Applying validated manifests in ${namespace}`);
    await execute("kubectl apply", "kubectl", ["apply", "--namespace", namespace, "-f", renderedManifestPath], cloneDir, 5 * 60 * 1000);
    await execute("kubectl rollout restart", "kubectl", ["rollout", "restart", `deployment/${safeAppName}`, "--namespace", namespace], cloneDir, 60000);

    // 9. Wait for rollout
    console.log(`[deploy] Waiting for rollout to complete`);
    try {
      await execute(
        "kubectl rollout status",
        "kubectl",
        ["rollout", "status", `deployment/${safeAppName}`, "--namespace", namespace, "--timeout=5m"],
        cloneDir,
        6 * 60 * 1000
      );
    } catch (rolloutErr) {
      let diagnostic = "";
      try {
        const pods = JSON.parse(await execute("kubectl get pods", "kubectl", ["get", "pods", "--namespace", namespace, "-l", `app=${safeAppName}`, "-o", "json"], cloneDir, 30000));
        const waiting = pods.items?.flatMap(p => p.status?.containerStatuses || []).map(c => c.state?.waiting).find(Boolean);
        diagnostic = waiting?.reason ? `${waiting.reason}${waiting.message ? `: ${waiting.message}` : ""}` : "";
      } catch {}
      throw new Error(`Kubernetes rollout failed for deployment ${safeAppName}: ${diagnostic || rolloutErr.message}`);
    }

    const deployment = JSON.parse(await execute("kubectl get deployment", "kubectl", ["get", "deployment", safeAppName, "--namespace", namespace, "-o", "json"], cloneDir, 30000));
    validateDeploymentSecurity(deployment);
    const applicationContainer = assertDeploymentImage(deployment, safeAppName, imageTag);
    const desired = deployment.spec?.replicas ?? 1;
    const status = deployment.status || {};
    if (deployment.metadata?.name !== safeAppName || (status.observedGeneration ?? 0) < (deployment.metadata?.generation ?? 0) ||
        (status.updatedReplicas ?? 0) < desired || (status.readyReplicas ?? 0) < desired ||
        (status.availableReplicas ?? 0) < desired || (status.unavailableReplicas ?? 0) > 0) {
      throw new Error(`Deployment ${safeAppName} is not ready (${status.readyReplicas ?? 0}/${desired} ready)`);
    }

    // Only pods of the deployment's CURRENT ReplicaSet count. During a rolling update the old ReplicaSet's pods can
    // still be Running and ready while they terminate, so selecting by app label alone can pick an old pod.
    const currentHash = currentPodTemplateHash(deployment, JSON.parse(await execute(
      "kubectl get replicasets",
      "kubectl",
      ["get", "replicasets", "--namespace", namespace, "-l", `app=${safeAppName}`, "-o", "json"],
      cloneDir,
      30000
    )), safeAppName);
    const deployedPods = JSON.parse(await execute(
      "kubectl get deployed pods",
      "kubectl",
      ["get", "pods", "--namespace", namespace, "-l", `app=${safeAppName},pod-template-hash=${currentHash}`, "-o", "json"],
      cloneDir,
      30000
    ));
    const runningPod = selectCurrentPod(deployedPods, applicationContainer.name, currentHash, imageTag);
    const podContainerStatus = (runningPod.status?.containerStatuses || []).find(container => container.name === applicationContainer.name);
    const runningImageId = String(podContainerStatus?.imageID || "").trim();
    if (!runningImageId) throw new Error(`Running pod did not report an image ID for ${applicationContainer.name}`);

    const service = JSON.parse(await execute("kubectl get service", "kubectl", ["get", "service", safeAppName, "--namespace", namespace, "-o", "json"], cloneDir, 30000));
    const nodePort = service.spec?.ports?.[0]?.nodePort;
    if (service.metadata?.name !== safeAppName || service.metadata?.namespace !== namespace || service.spec?.type !== "NodePort" || !Number.isInteger(nodePort)) {
      throw new Error(`Service ${safeAppName} is not a valid NodePort service`);
    }

    // 10. Discover the NodePort endpoint directly. Avoid minikube service --url,
    // which can create a Docker-driver tunnel and block for up to a minute.
    console.log("[deploy] Getting Minikube IP for NodePort service");
    let minikubeIp;
    try {
      minikubeIp = String(await execute("minikube ip", "minikube", ["ip"], cloneDir, 10000)).trim();
    } catch (ipError) {
      throw new Error("Unable to discover Minikube IP for service " + safeAppName + ": " + ipError.message);
    }
    if (!minikubeIp || /\s/.test(minikubeIp)) throw new Error("Invalid Minikube IP for service " + safeAppName);
    let stagingUrl = "http://" + minikubeIp + ":" + nodePort;
    stagingUrl = String(stagingUrl || "").split("\n")[0].trim();
    let parsedUrl;
    try { parsedUrl = new URL(stagingUrl); } catch { throw new Error(`Invalid staging URL for service ${safeAppName}`); }
    if (!["http:", "https:"].includes(parsedUrl.protocol) || !parsedUrl.hostname || stagingUrl.includes("minikube-url-unavailable")) {
      throw new Error(`Invalid staging URL for service ${safeAppName}`);
    }
    stagingUrl = parsedUrl.toString().replace(/\/$/, "");

    let readinessError;
    for (let attempt = 1; attempt <= 10; attempt++) {
      try {
        const response = await axios.get(stagingUrl, { timeout: 5000, validateStatus: code => code >= 200 && code < 400 });
        if (response.status >= 200 && response.status < 400) { readinessError = null; break; }
      } catch (err) { readinessError = err; }
      if (attempt < 10) await new Promise(resolve => setTimeout(resolve, 3000));
    }
    if (readinessError) throw new Error(`Staging URL ${stagingUrl} did not become ready: ${readinessError.message}`);

    console.log(`[deploy] Staging URL: ${stagingUrl}`);

    // 11. Record deployment in DB
    const successRecord = await pool.query(
      `INSERT INTO deployment_history
       (project_id, pipeline_execution_id, deployment_attempt, status, deployed_at, staging_url, dockerfile_source, manifest_source, app_name, image_tag)
       VALUES ($1, $2, $3, 'SUCCESS', NOW(), $4, $5, $6, $7, $8) RETURNING id`,
      [projectId, pipelineExecutionId, imageIdentity.attempt, stagingUrl, dockerfileSource, manifestSource, safeAppName, imageTag]
    );
    await recordPolicyValidation(successRecord?.rows?.[0]?.id, policyValidation);

    if(provenance?.artifact){
      const deployed=await pool.query("SELECT id FROM deployment_history WHERE project_id=$1 AND pipeline_execution_id=$2 AND status='SUCCESS' ORDER BY id DESC LIMIT 1",[projectId,pipelineExecutionId]);
      await require('./stageProvenance').attest(pool,{projectId,executionId:pipelineExecutionId,userId},'Deploy',deployed.rows[0].id,{commit:sourceCommit,reports:[{kind:'generated-staging-verification',bytes:Buffer.from(JSON.stringify({sourceCommit,localImageId,runningImageId,artifact:provenance.artifact.sha256,stagingUrl}))}],reportHash:require('./deploymentEligibility').digest({sourceCommit,localImageId,runningImageId,artifact:provenance.artifact.sha256,stagingUrl}),tool:`Pinned nginx image; built ${localImageId}; running ${runningImageId}`});
    }

    // 12. Update project's target_url for DAST
    await pool.query(
      "UPDATE projects SET target_url = $1 WHERE id = $2 AND user_id = $3",
      [stagingUrl, projectId, userId]
    );

    return {
      stagingUrl, dockerfileSource, manifestSource, safeAppName, namespace,
      imageTag, sourceCommit, localImageId, runningImageId, imageScan,
      executionId: imageIdentity.executionId, attempt: imageIdentity.attempt,
    };

  } catch (err) {
    console.error(`[deploy] Deployment failed for project ${projectId}:`, err.message);

    // Record failure in DB
    if (authorizedProject && pipelineContextValidated) {
      try {
        const failedRecord = await pool.query(
          `INSERT INTO deployment_history (project_id, pipeline_execution_id, deployment_attempt, status, deployed_at, failure_reason)
           VALUES ($1, $2, $3, 'FAILED', NOW(), $4) RETURNING id`,
          [projectId, pipelineExecutionId, Number.isInteger(options.attempt) ? options.attempt : 1, err.message || "Unknown error"]
        );
        await recordPolicyValidation(failedRecord?.rows?.[0]?.id, policyValidation);
      } catch {}
    }

    throw err;
  } finally {
    // Cleanup clone directory
    if (cloneDir && fs.existsSync(cloneDir)) {
      try { fs.rmSync(cloneDir, { recursive: true, force: true }); } catch {}
    }
  }
}

// pod-template-hash of the ReplicaSet that belongs to the deployment's current revision (owner uid must match).
function currentPodTemplateHash(deployment, replicaSets, appName) {
  const revision = deployment?.metadata?.annotations?.["deployment.kubernetes.io/revision"];
  const uid = deployment?.metadata?.uid;
  if (!revision || !uid) throw new Error(`Deployment ${appName} has no current revision; cannot identify its pods`);
  const current = (replicaSets?.items || []).filter(rs =>
    rs.metadata?.annotations?.["deployment.kubernetes.io/revision"] === revision &&
    (rs.metadata?.ownerReferences || []).some(o => o.kind === "Deployment" && o.uid === uid));
  const hash = current.length === 1 ? current[0].metadata?.labels?.["pod-template-hash"] : null;
  if (!hash || !/^[a-z0-9]{1,20}$/.test(hash)) throw new Error(`Deployment ${appName} revision ${revision} has no unique current ReplicaSet`);
  return hash;
}

// A ready, non-terminating pod of the current ReplicaSet; every such pod must run the expected image.
function selectCurrentPod(pods, containerName, hash, imageTag) {
  const live = (pods?.items || []).filter(pod => pod.metadata?.labels?.["pod-template-hash"] === hash && !pod.metadata?.deletionTimestamp);
  const ready = live.filter(pod => pod.status?.phase === "Running" &&
    (pod.status?.containerStatuses || []).some(c => c.name === containerName && c.ready));
  if (!ready.length) throw new Error(`No ready pod is running the deployed application container ${containerName}`);
  for (const pod of ready) {
    const container = (pod.spec?.containers || []).find(c => c.name === containerName);
    if (container?.image !== imageTag) throw new Error(`Running pod does not reference expected image ${imageTag}`);
  }
  return ready[0];
}

// IaC stage: put the files the deploy stage would generate into the scanned checkout (only those the repository
// does not have), so the IaC scan covers whichever files are used. Returns the file sources.
function materializeForScan(repoDir, { projectId, projectName, promoteTarget = "none" }) {
  const found = require("./fileValidation").detect(repoDir);
  const stack = detectStack(repoDir);
  if (found.dockerfile !== "existing") fs.writeFileSync(path.join(repoDir, "Dockerfile"), generateDockerfileContent(stack, repoDir), "utf8");
  if (found.manifests !== "existing") {
    const { deployment, service } = generateK8sManifests(projectName || `project-${projectId}`, `cloudsentinel/p-${projectId}:scan`, detectContainerPort(stack, repoDir), stack, getProjectNamespace(projectId));
    const dir = path.join(repoDir, "k8s-generated");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "deployment.yaml"), deployment, "utf8");
    fs.writeFileSync(path.join(dir, "service.yaml"), service, "utf8");
  }
  return require("./fileValidation").sources(found, { promoteTarget });
}

module.exports = { STDOUT_LOGGER, materializeForScan, detectStack, deployProject, detectContainerPort, generateDockerfileContent, generateK8sManifests, getProjectNamespace, currentPodTemplateHash, selectCurrentPod };
