'use strict';
// Module 3 FR-10.4: deterministic severity per threat.
//
//   likelihood = exposure + noAuth
//     exposure: public 3 (reachable from the internet) | internal 2 (cluster or data tier) | build-only 1 (CI / GitHub)
//     noAuth:   +1 when the affected process (or the process a flow reaches) has API routes and no authentication
//               mechanism was detected in its code
//   impact     = 3 credentials or secrets | 2 user data | 1 availability or other
//   score      = likelihood x impact   (1..12)
//   severity   = CRITICAL >= 8, HIGH 6-7, MEDIUM 3-5, LOW 1-2
//
// Documented in docs/threat-modeling.md. The same numbers are stored with every threat (likelihood_score,
// impact_score) so the result can be recomputed by hand.
const EXPOSURE = { public: 3, internal: 2, 'build-only': 1 };
const IMPACT = { credentials: 3, secrets: 3, user_data: 2, availability: 1, other: 1 };
const FORMULA = 'likelihood (exposure: public 3, internal 2, build-only 1; +1 when the route group has no authentication) x impact (credentials or secrets 3, user data 2, availability or other 1); CRITICAL >= 8, HIGH 6-7, MEDIUM 3-5, LOW 1-2';

function band(score) {
  if (score >= 8) return 'CRITICAL';
  if (score >= 6) return 'HIGH';
  if (score >= 3) return 'MEDIUM';
  return 'LOW';
}

function compute({ exposure, noAuth = false, impact }) {
  if (!(exposure in EXPOSURE)) throw new Error(`Unknown exposure ${exposure}`);
  if (!(impact in IMPACT)) throw new Error(`Unknown impact ${impact}`);
  const likelihood = EXPOSURE[exposure] + (noAuth ? 1 : 0);
  const impactScore = IMPACT[impact];
  const score = likelihood * impactScore;
  return { severity: band(score), likelihood, impact: impactScore, score, exposure, noAuth: !!noAuth, impactClass: impact,
    explanation: `${exposure} (${EXPOSURE[exposure]})${noAuth ? ' + no authentication (1)' : ''} = likelihood ${likelihood}; impact ${impact.replace('_', ' ')} = ${impactScore}; ${likelihood} x ${impactScore} = ${score} -> ${band(score)}` };
}

module.exports = { compute, band, EXPOSURE, IMPACT, FORMULA };
