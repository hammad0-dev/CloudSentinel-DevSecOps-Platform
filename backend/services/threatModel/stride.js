'use strict';
// Module 3 FE-3: STRIDE per element (Microsoft SDL threat modeling).
//   external entity -> Spoofing, Repudiation
//   process         -> Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege
//   data store      -> Tampering, Repudiation, Information disclosure, Denial of service
//   data flow       -> Tampering, Information disclosure, Denial of service
// Each rule in rules.js lists its categories; categories that do not apply to the element type are dropped, and a rule
// whose categories all drop does not produce a threat. Every threat therefore has at least one valid category.
const crypto = require('node:crypto');
const { RULES } = require('./rules');
const severity = require('./severity');
const { CONTROLS, controlNames } = require('./controls');

const CATEGORIES = { S: 'Spoofing', T: 'Tampering', R: 'Repudiation', I: 'Information disclosure', D: 'Denial of service', E: 'Elevation of privilege' };
const PER_ELEMENT = { external_entity: ['S', 'R'], process: ['S', 'T', 'R', 'I', 'D', 'E'], data_store: ['T', 'R', 'I', 'D'], data_flow: ['T', 'I', 'D'] };

function exposureOf(el, ctx) {
  if (el.elementType === 'data_flow') {
    const from = ctx.byId.get(el.from), to = ctx.byId.get(el.to);
    if (from?.boundary === 'build' || to?.boundary === 'build' || from?.kind === 'github') return 'build-only';
    return from?.boundary === 'internet' || to?.public ? 'public' : 'internal';
  }
  if (el.kind === 'github' || el.boundary === 'build') return 'build-only';
  if (el.public || (el.kind === 'database' && el.facts?.reachableFromOutside)) return 'public';
  return 'internal';
}
// "+1 if no auth on the route group" (route-based rules only): the process (or the process a flow reaches) has
// routes and no authentication mechanism was detected.
function noAuthOf(el, ctx) {
  const target = el.elementType === 'data_flow' ? ctx.byId.get(el.to) : el.runs ? ctx.byId.get(el.runs) : el;
  if (!target || !['frontend', 'backend'].includes(target.kind)) return false;
  const routes = ctx.routes.filter(r => r.component === target.id);
  return routes.length > 0 && !(target.facts?.authMechanism || []).length;
}

const fingerprint = (projectId, ruleId, elementId) => crypto.createHash('sha256').update(JSON.stringify([projectId ?? null, 'THREAT_MODEL', ruleId, elementId])).digest('hex');

function analyze(model, { projectId = null } = {}) {
  const byId = new Map(model.components.map(c => [c.id, c]));
  const ctx = { model, byId, routes: model.routes || [] };
  const elements = [
    ...model.components.map(c => ({ ...c, elementType: c.type })),
    ...model.flows.map(f => ({ ...f, elementType: 'data_flow', kind: 'flow', name: `${byId.get(f.from)?.name || f.from} → ${byId.get(f.to)?.name || f.to}` })),
  ];
  const threats = [];
  for (const rule of RULES) {
    for (const el of elements) {
      if (!rule.appliesTo.includes(el.kind)) continue;
      const stride = rule.stride.filter(s => PER_ELEMENT[el.elementType].includes(s));
      if (!stride.length) continue;
      let evidence = null;
      try { evidence = rule.when(el, ctx); } catch { evidence = null; }
      if (!evidence || !evidence.length) continue;
      const exposure = exposureOf(el, ctx);
      const noAuth = rule.routeBased ? noAuthOf(el, ctx) : false;
      const sev = severity.compute({ exposure, noAuth, impact: rule.impact });
      const component = el.elementType === 'data_flow' ? byId.get(el.to) : el;
      const host = component?.runs ? byId.get(component.runs) : component;
      threats.push({
        ruleId: rule.id, title: rule.title, description: rule.description, impact: rule.impactText,
        stride, strideNames: stride.map(s => CATEGORIES[s]),
        elementType: el.elementType, componentId: el.elementType === 'data_flow' ? el.id : el.id, componentName: el.name, componentKind: el.kind,
        componentDir: host?.dir || '',
        severity: sev.severity, likelihoodScore: sev.likelihood, impactScore: sev.impact, score: sev.score, severityExplanation: sev.explanation, exposure, noAuth,
        mitigation: rule.mitigation, references: rule.references, controls: rule.controls, controlNames: controlNames(rule.controls),
        evidence: evidence.slice(0, 10).map(e => ({ file: String(e.file || '').slice(0, 300), ...(Number.isInteger(e.line) ? { line: e.line } : {}), ...(e.note ? { note: String(e.note).slice(0, 200) } : {}) })),
        status: rule.controls.some(c => CONTROLS[c]?.pipeline) ? 'PENDING' : 'NOT_COVERED', linkedFindings: [],
        fingerprint: fingerprint(projectId, rule.id, el.id),
      });
    }
  }
  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  threats.sort((a, b) => rank[a.severity] - rank[b.severity] || b.score - a.score || a.ruleId.localeCompare(b.ruleId) || a.componentId.localeCompare(b.componentId));
  return threats;
}

module.exports = { analyze, CATEGORIES, PER_ELEMENT, exposureOf, noAuthOf, fingerprint };
