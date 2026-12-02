'use strict';
// Password rules, the same as the registration form (frontend/src/utils/passwordRules.js), enforced on the server.
// bcrypt only uses the first 72 bytes, so longer passwords are refused instead of being silently truncated.
const RULES = [
  { id: 'len', label: 'At least 8 characters', test: (p) => p.length >= 8 },
  { id: 'lower', label: 'One lowercase letter (a-z)', test: (p) => /[a-z]/.test(p) },
  { id: 'upper', label: 'One uppercase letter (A-Z)', test: (p) => /[A-Z]/.test(p) },
  { id: 'num', label: 'One number (0-9)', test: (p) => /[0-9]/.test(p) },
  { id: 'special', label: 'One special character', test: (p) => /[^a-zA-Z0-9]/.test(p) },
];
const MAX_BYTES = 72;

// Returns the labels of the rules the password breaks (empty when it is acceptable).
function passwordProblems(password) {
  if (typeof password !== 'string') return ['A password is required'];
  const problems = RULES.filter((r) => !r.test(password)).map((r) => r.label);
  if (Buffer.byteLength(password, 'utf8') > MAX_BYTES) problems.push(`At most ${MAX_BYTES} bytes`);
  return problems;
}

module.exports = { RULES, MAX_BYTES, passwordProblems };
