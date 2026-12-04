'use strict';
// Module 3: Threat Modeling & Attack Surface Analysis.
//   buildThreatModel(repoDir, context) -> { architecture, model, attackSurface, threats, summary }
// Deterministic and rule-based (no LLM). Reads repository files only; never secret values.
//   architecture.js  FE-1/FE-2 components, flows, trust boundaries
//   attackSurface.js FE-4 entry points
//   stride.js        FE-3 STRIDE per element over the rule table in rules.js
//   severity.js      FR-10.4 likelihood x impact
//   controls.js      FE-5 pipeline controls and CONFIRMED / MITIGATED / NOT_COVERED / PENDING
const architecture = require('./architecture');
const attackSurface = require('./attackSurface');
const stride = require('./stride');
const { RULES } = require('./rules');
const controls = require('./controls');
const severity = require('./severity');

const METHOD_VERSION = 'cloudsentinel-stride-rules/1';

function summarize(threats) {
  const count = (key, values) => Object.fromEntries(values.map(v => [v, threats.filter(t => (Array.isArray(t[key]) ? t[key].includes(v) : t[key] === v)).length]));
  return {
    total: threats.length,
    bySeverity: count('severity', ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
    byStride: count('stride', ['S', 'T', 'R', 'I', 'D', 'E']),
    byStatus: count('status', controls.STATUSES),
  };
}

// Status of every threat for one execution's evidence (null = nothing has run yet).
function applyStatuses(threats, evidence) {
  const byId = new Map(RULES.map(r => [r.id, r]));
  return threats.map(t => {
    const rule = byId.get(t.ruleId);
    if (!rule) return t;
    const { status, linkedFindings } = controls.statusFor(rule, t, evidence);
    return { ...t, status, linkedFindings };
  });
}

function buildFromSource(source, context = {}) {
  const model = architecture.buildArchitecture(source, context);
  const surface = attackSurface.build(model, context);
  let threats = stride.analyze(model, { projectId: context.projectId ?? null });
  if (context.evidence !== undefined) threats = applyStatuses(threats, context.evidence);
  const { architecture: arch, partial, notes, detected, components, flows, trustBoundaries, routes, sources } = model;
  return {
    method: METHOD_VERSION, formula: severity.FORMULA,
    architecture: arch, partial, notes,
    model: { components, flows, trustBoundaries, detected, sources, routes },
    attackSurface: surface, threats, summary: summarize(threats),
  };
}

async function buildThreatModel(repoDir, context = {}) {
  const source = await architecture.readSource(repoDir);
  return buildFromSource(source, context);
}

module.exports = { buildThreatModel, buildFromSource, applyStatuses, summarize, METHOD_VERSION, RULES, CONTROLS: controls.CONTROLS };
