"use strict";

const crypto = require("crypto");
const { DockerAdapterError } = require("./dockerAdapter");

const RESERVED = new Set(["minikube", "bridge", "host", "none"]);
const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/;
const ID = /^[a-f0-9]{12,64}$/i;
const POOL = { base: [172, 30, 0, 0], prefix: 16, size: 28 };

class NetworkProvisionError extends Error {
  constructor(code, message, meta = {}) { super(message); this.name = "NetworkProvisionError"; this.code = code; Object.assign(this, meta); }
}
const fail = (code, message, meta) => { throw new NetworkProvisionError(code, message, meta); };

function safePart(value, field) { const s = String(value || ""); if (!NAME.test(s)) fail("INVALID_ID", `invalid ${field}`); return s; }
function identity(scanIdentity) {
  if (!scanIdentity || typeof scanIdentity !== "object") fail("INVALID_IDENTITY", "scan identity is required");
  const project = safePart(scanIdentity.projectId, "project");
  const execution = safePart(scanIdentity.executionId, "execution");
  const scan = safePart(scanIdentity.scanId, "scan");
  const lifecycle = crypto.randomUUID();
  const hash = crypto.createHash("sha256").update(`${project}|${execution}|${scan}|${lifecycle}`).digest("hex").slice(0, 12);
  return Object.freeze({ projectId: project, executionId: execution, scanId: scan, lifecycleUuid: lifecycle, hash });
}
function labels(i, role) { return {
  "cloudsentinel.owner": `cloudsentinel-${i.hash}`,
  "cloudsentinel.project": i.projectId, "cloudsentinel.execution": i.executionId,
  "cloudsentinel.scan": i.scanId, "cloudsentinel.lifecycle": i.lifecycleUuid,
  "cloudsentinel.role": role, "cloudsentinel.contract": "1.1",
}; }
function names(i, role) { return `cs-net-${i.projectId}-${i.executionId}-${i.scanId}-${i.hash}-${role}`; }
function ipToNumber(a) { return a.reduce((n, x) => (n * 256) + Number(x), 0); }
function subnetFor(i, used = []) {
  const offset = parseInt(i.hash.slice(0, 6), 16) % 4096;
  const base = ipToNumber(POOL.base) + (offset * 16);
  const octets = [(base >>> 24) & 255, (base >>> 16) & 255, (base >>> 8) & 255, base & 255];
  const subnet = `${octets.join(".")}/${POOL.size}`;
  if (!Array.isArray(used) || used.some(x => typeof x === "string" && x.startsWith(`${octets[0]}.${octets[1]}.${octets[2]}.`))) fail("SUBNET_CONFLICT", "candidate subnet overlaps observed allocation");
  return { subnet, gateway: `${octets[0]}.${octets[1]}.${octets[2]}.1` };
}
function parseNetwork(raw) {
  let value; try { value = typeof raw === "string" ? JSON.parse(raw) : raw; } catch (_) { fail("MALFORMED_OUTPUT", "network inspect is not JSON"); }
  if (Array.isArray(value)) value = value[0];
  if (!value || !ID.test(String(value.Id || "")) || typeof value.Name !== "string" || !NAME.test(value.Name.replace(/^\//, ""))) fail("MALFORMED_OUTPUT", "network identity is incomplete");
  const labelsValue = value.Labels;
  const config = value.IPAM?.Config;
  if (!labelsValue || typeof labelsValue !== "object" || !Array.isArray(config) || !config[0]?.Subnet || !config[0]?.Gateway) fail("MALFORMED_OUTPUT", "network security fields are incomplete");
  const ipv6 = value.EnableIPv6 === true || value.Options?.["com.docker.network.enable_ipv6"] === "true";
  const containers = value.Containers && typeof value.Containers === "object" ? Object.keys(value.Containers) : [];
  return { id: value.Id, name: value.Name.replace(/^\//, ""), labels: labelsValue, driver: value.Driver, internal: value.Internal === true, ipv6, subnet: config[0].Subnet, gateway: config[0].Gateway, containerIds: containers };
}
function verifyNetwork(reference, observation) {
  if (!reference || !observation || reference.id !== observation.id) return { verified: false, reasons: ["ID_MISMATCH"] };
  const reasons = [];
  if (!reference.name || RESERVED.has(reference.name)) reasons.push("RESERVED_NETWORK");
  if (reference.labels["cloudsentinel.scan"] !== reference.scanIdentity.scanId || observation.labels["cloudsentinel.scan"] !== reference.scanIdentity.scanId) reasons.push("OWNERSHIP_MISMATCH");
  if (observation.labels["cloudsentinel.owner"] !== reference.labels["cloudsentinel.owner"]) reasons.push("OWNER_MISMATCH");
  if (observation.ipv6 !== false || observation.internal !== true || observation.subnet !== reference.subnet || observation.gateway !== reference.gateway) reasons.push("ISOLATION_MISMATCH");
  return { verified: reasons.length === 0, reasons };
}

class OwnedDockerNetworks {
  constructor({ adapter, observe = async () => ({ usedSubnets: [], hostRoutes: [] }) } = {}) {
    if (!adapter || typeof adapter.run !== "function") fail("INVALID_ADAPTER", "Docker adapter is required");
    this.adapter = adapter; this.observe = observe; this.active = new Map();
  }
  async create(scanIdentity, { roles = ["scanner", "fixture"] } = {}) {
    const i = identity(scanIdentity);
    if (this.active.has(i.scanId)) fail("DUPLICATE_SCAN", "scan identity is already active");
    this.active.set(i.scanId, { identity: i, resources: [] });
    const created = [];
    try {
      const env = await this.observe();
      if (!env || env.complete === false || !Array.isArray(env.usedSubnets) || !Array.isArray(env.hostRoutes)) fail("EVIDENCE_INCOMPLETE", "subnet and route observations are required");
      const allocated = [];
      for (const role of roles) {
        if (!["scanner", "fixture"].includes(role)) fail("INVALID_ROLE", "unsupported network role");
        const roleIdentity = { hash: crypto.createHash("sha256").update(i.hash + "|" + role).digest("hex") };
        const { subnet, gateway } = subnetFor(roleIdentity, env.usedSubnets.concat(env.hostRoutes, allocated));
        allocated.push(subnet);
        const name = names(i, role); const networkLabels = labels(i, role);
        const args = ["network", "create", "--driver", "bridge", "--internal", "--ipv6=false", "--subnet", subnet, "--gateway", gateway];
        for (const [key, value] of Object.entries(networkLabels)) args.push("--label", `${key}=${value}`);
        args.push(name);
        const result = await this.adapter.run(args);
        const id = result.objectId || String(result.stdout || "").trim();
        if (!ID.test(id)) fail("UNCERTAIN_CREATE", "network creation did not return an immutable ID");
        const inspected = parseNetwork((await this.adapter.run(["inspect", "--format", "{{json .}}", id])).stdout);
        const reference = { id, name, labels: networkLabels, subnet, gateway, ipv6: false, internal: true, scanIdentity: i, role, provenance: "trusted-docker-inspect", createdAt: new Date().toISOString() };
        const check = verifyNetwork(reference, inspected); if (!check.verified) fail("NETWORK_NOT_VERIFIED", check.reasons.join(","));
        created.push(reference); this.active.get(i.scanId).resources.push(reference);
      }
      return Object.freeze({ scanIdentity: i, networks: created.map(Object.freeze) });
    } catch (err) {
      await this.cleanup(i.scanId).catch(() => {});
      throw err;
    }
  }
  async cleanup(scanId) {
    const state = this.active.get(String(scanId)); if (!state) return { cleaned: true, residual: [] };
    const residual = [];
    for (const resource of [...state.resources].reverse()) {
      try {
        const current = parseNetwork((await this.adapter.run(["inspect", "--format", "{{json .}}", resource.id])).stdout);
        const check = verifyNetwork(resource, current); if (!check.verified) { residual.push({ id: resource.id, reason: check.reasons }); continue; }
        await this.adapter.run(["rm", resource.id]);
      } catch (err) { residual.push({ id: resource.id, reason: err.code || err.message }); }
    }
    if (!residual.length) this.active.delete(String(scanId));
    return { cleaned: residual.length === 0, residual };
  }
}

module.exports = { OwnedDockerNetworks, NetworkProvisionError, identity, labels, names, parseNetwork, verifyNetwork, subnetFor };
