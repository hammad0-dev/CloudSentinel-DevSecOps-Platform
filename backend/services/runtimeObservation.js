"use strict";

const crypto = require("crypto");
const ID = /^[a-f0-9]{12,64}$/i;

class ObservationError extends Error {
  constructor(code, message, meta = {}) { super(message); this.name = "ObservationError"; this.code = code; Object.assign(this, meta); }
}
const fail = (code, message, meta) => { throw new ObservationError(code, message, meta); };

function json(text, label) { try { return typeof text === "string" ? JSON.parse(text) : text; } catch (_) { fail("MALFORMED_OUTPUT", `${label} output is not JSON`); } }
function inspect(adapter, id, kind) {
  if (!ID.test(String(id || ""))) fail("INVALID_ID", `invalid ${kind} id`);
  return adapter.run(["inspect", "--format", "{{json .}}", String(id)]).then(r => json(r.stdout, `${kind} inspect`));
}
function routeCheck(routes) {
  if (!Array.isArray(routes)) fail("MALFORMED_ROUTES", "route observation is incomplete");
  if (routes.some(r => !r || r.defaultRoute === true || r.family === 6 || r.ipv6 === true)) fail("UNSAFE_ROUTE", "default or IPv6 route detected");
  return true;
}
function memberships(container, expected, role) {
  const names = Object.keys(container.NetworkSettings?.Networks || {});
  const allowed = role === "scanner" ? [expected.scannerNetworkId] : [expected.scannerNetworkId, expected.fixtureNetworkId];
  if (names.length !== allowed.length || names.some(n => !allowed.includes(n))) fail("UNEXPECTED_MEMBERSHIP", `${role} network membership is unsafe`);
  return names;
}

class RuntimeObservation {
  constructor({ adapter, probeExecutor } = {}) {
    if (!adapter || typeof adapter.run !== "function") fail("INVALID_ADAPTER", "Docker adapter is required");
    if (typeof probeExecutor !== "function") fail("INVALID_PROBE", "probe executor is required");
    this.adapter = adapter; this.probeExecutor = probeExecutor;
    this.acceptanceClient = null;
  }
  bindAcceptanceClient(client, resource) {
    if (!client || typeof client.probe !== "function" || !resource?.id) fail("INVALID_PROBE", "trusted acceptance client is required");
    this.acceptanceClient = { client, resource };
  }
  clearAcceptanceClient() { this.acceptanceClient = null; }
  async collect({ projectId, executionId, scanId, gatewayContainerId, scannerContainerId, scannerNetworkId, fixtureNetworkId, target, stagedPolicy }) {
    if (![projectId, executionId, scanId].every(v => /^[a-z0-9_.-]+$/i.test(String(v)))) fail("INVALID_IDENTITY", "scan identity is invalid");
    if (!stagedPolicy?.policyDigest) fail("MISSING_POLICY", "staged policy digest is required");
    const [gateway, scanner] = await Promise.all([inspect(this.adapter, gatewayContainerId, "gateway"), inspect(this.adapter, scannerContainerId, "scanner")]);
    const expected = { scannerNetworkId, fixtureNetworkId };
    const scannerMemberships = memberships(scanner, expected, "scanner");
    const gatewayMemberships = memberships(gateway, expected, "gateway");
    if (scanner.HostConfig?.Privileged === true || scanner.HostConfig?.NetworkMode === "host" || gateway.HostConfig?.Privileged === true || gateway.HostConfig?.NetworkMode === "host") fail("UNSAFE_CONTAINER", "privileged or host networking detected");
    for (const c of [scanner, gateway]) {
      if ((c.HostConfig?.CapAdd || []).some(x => String(x).toUpperCase() === "NET_ADMIN") || (c.Mounts || []).some(x => String(x.Source || "").includes("docker.sock"))) fail("UNSAFE_CONTAINER", "NET_ADMIN or Docker socket detected");
    }
    const routes = await this.probeExecutor({ type: "routes", scannerContainerId, commands: [["ip", "-j", "route"], ["ip", "-j", "-6", "route"], ["ip", "-j", "address"]] });
    const routeData = { ipv4: json(routes.ipv4, "IPv4 route"), ipv6: json(routes.ipv6, "IPv6 route"), addresses: json(routes.addresses, "address") };
    routeCheck(routeData.ipv4); routeCheck(routeData.ipv6);
    if (routeData.ipv6.length || routeData.addresses.some(x => x.addr_info?.some(a => a.family === "inet6"))) fail("IPV6_EXPOSED", "IPv6 exposure detected");
    const squid = await this.probeExecutor({ type: "squid", gatewayContainerId, configPath: stagedPolicy.containerPath, commands: [] });
    if (squid.processReady !== true || squid.configPath !== stagedPolicy.containerPath || squid.policyDigest !== stagedPolicy.policyDigest) fail("POLICY_NOT_ACTIVE", "Squid process/config evidence does not match staged policy");
    const probes = this.acceptanceClient ? await Promise.all([[ "positive-fixture", "http", target ], [ "negative-proxy", "proxy", target ], [ "negative-connect", "connect", target ], [ "negative-direct-bypass", "tcp", target ], [ "negative-redirect", "http", target.sameOriginRedirect || target ], [ "negative-alternate-host", "http", target.unauthorizedHost || target ], [ "negative-port", "http", target.unauthorizedPortTarget || target ]].map(async ([name, kind, probeTarget]) => ({ ...(await this.acceptanceClient.client.probe(this.adapter, this.acceptanceClient.resource, kind, probeTarget, { proxy: target.proxy, host: target.ip, port: target.port })), name, expected: name === "positive-fixture" ? "ALLOW" : "DENY" }))) : await this.probeExecutor({ type: "connectivity", target, gatewayContainerId, scannerContainerId });
    const required = ["positive-fixture", "negative-proxy", "negative-connect", "negative-direct-bypass", "negative-redirect", "negative-alternate-host", "negative-port"];
    if (!Array.isArray(probes) || probes.length < required.length) fail("INCOMPLETE_PROBES", "mandatory connectivity probes are missing");
    for (const p of probes) if (!p || !["ALLOW", "DENY"].includes(p.actual) || p.expected !== p.actual) fail("CONNECTIVITY_FAILED", "connectivity result contradicts expectation");
    const complete = true;
    return Object.freeze({ schemaVersion: "1.1", projectId, executionId, scanId, gatewayContainerId, scannerContainerId, scannerNetworkId, fixtureNetworkId, memberships: { scanner: scannerMemberships, gateway: gatewayMemberships }, routes: routeData, ipv4: true, ipv6: false, defaultGateway: null, squidPolicyDigest: stagedPolicy.policyDigest, target, positiveConnectivity: true, negativeConnectivity: true, directTcpBypass: false, observedAt: new Date().toISOString(), provenance: ["docker-inspect", "docker-exec", "gateway-inspection", "connectivity-probe"], complete, independent: true, verification: "RUNTIME_OBSERVED" });
  }
}

function runtimeReady(evidence) { return Boolean(evidence && evidence.complete === true && evidence.independent === true && evidence.verification === "RUNTIME_OBSERVED" && evidence.directTcpBypass === false && evidence.ipv6 === false); }
module.exports = { RuntimeObservation, ObservationError, runtimeReady, routeCheck };
