// Password rules shown on Register and Account settings. The backend enforces the same list
// (backend/services/passwordPolicy.js) for change-password.
export const PASSWORD_RULES = [
  { id: "len", label: "At least 8 characters", test: (p) => p.length >= 8 },
  { id: "lower", label: "One lowercase letter (a–z)", test: (p) => /[a-z]/.test(p) },
  { id: "upper", label: "One uppercase letter (A–Z)", test: (p) => /[A-Z]/.test(p) },
  { id: "num", label: "One number (0–9)", test: (p) => /[0-9]/.test(p) },
  { id: "special", label: "One special character", test: (p) => /[^a-zA-Z0-9]/.test(p) },
];

export const passwordRuleStatus = (password) => PASSWORD_RULES.map((r) => ({ ...r, met: r.test(password || "") }));
