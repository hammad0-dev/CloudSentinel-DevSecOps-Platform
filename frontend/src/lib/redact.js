// AWS account IDs never reach the screen: every JSON string the API returns passes maskAccountIds (lib/api.js).
// Only account IDs are masked (ECR registry prefix, ARN account field, a standalone 12-digit number); hosts, emails and
// other values stay as they are so live URLs and member lists keep working. No request echoes these values back.
const RULES = [
  [/\b\d{12}(?=\.dkr\.ecr\.)/g, "<account>"],
  [/(arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:)\d{12}(?=:)/gi, "$1<account>"],
  [/(?<![A-Za-z0-9.:/_-])\d{12}(?![A-Za-z0-9._-])/g, "<account>"],
];

export function maskAccountIds(value) {
  return RULES.reduce((s, [re, to]) => s.replace(re, to), value);
}

// Deep copy with every string masked (objects, arrays; other values unchanged). Depth-limited.
export function maskDeep(data, depth = 0) {
  if (typeof data === "string") return maskAccountIds(data);
  if (depth > 40 || data === null || typeof data !== "object") return data;
  if (Array.isArray(data)) return data.map((v) => maskDeep(v, depth + 1));
  if (data instanceof Blob || data instanceof ArrayBuffer) return data;
  const out = {};
  for (const [k, v] of Object.entries(data)) out[k] = maskDeep(v, depth + 1);
  return out;
}
