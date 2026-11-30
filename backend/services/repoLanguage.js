'use strict';
// Project language from the repository itself (GitHub GET /repos/:owner/:repo/languages: bytes per language).
// The majority by bytes among programming languages wins; markup, templates and build files (HTML, CSS, Jinja,
// Dockerfile, Shell, HCL, ...) never do, so a FastAPI app with large HTML templates is Python, not HTML.
// Manifests break ties and fill in the framework: requirements.txt / pyproject.toml -> Python (FastAPI, Flask,
// Django when listed), package.json -> JavaScript / TypeScript.
const NOT_PROGRAMMING = new Set(['HTML', 'CSS', 'SCSS', 'Sass', 'Less', 'Jinja', 'Jinja2', 'Mako', 'Handlebars', 'EJS', 'Pug', 'Twig', 'Smarty',
  'Dockerfile', 'Makefile', 'Shell', 'PowerShell', 'Batchfile', 'HCL', 'Procfile', 'Mustache', 'Vue', 'Svelte', 'Markdown', 'TeX', 'Roff',
  'Jupyter Notebook', 'Nix', 'Starlark', 'YAML', 'JSON']);
const ALIASES = { TypeScript: 'TypeScript', JavaScript: 'JavaScript', Python: 'Python', Cython: 'Python' };

function pythonFramework(text) {
  const t = String(text || '').toLowerCase();
  if (/(^|\n|\[|")\s*fastapi\b/.test(t) || /\bfastapi[<>=~!\s\]"]/.test(t)) return 'FastAPI';
  if (/(^|\n|\[|")\s*django\b/.test(t)) return 'Django';
  if (/(^|\n|\[|")\s*flask\b/.test(t)) return 'Flask';
  return null;
}

// languages: { Python: 12000, HTML: 90000, ... }; files: { 'requirements.txt': text?, 'pyproject.toml': text?, 'package.json': text? }
function chooseLanguage(languages = {}, files = {}) {
  const totals = {};
  for (const [name, bytes] of Object.entries(languages || {})) {
    if (NOT_PROGRAMMING.has(name) || !(Number(bytes) > 0)) continue;
    const key = ALIASES[name] || name;
    totals[key] = (totals[key] || 0) + Number(bytes);
  }
  const ranked = Object.entries(totals).sort((a, b) => b[1] - a[1]);
  const hasPython = files['requirements.txt'] !== undefined || files['pyproject.toml'] !== undefined;
  const hasNode = files['package.json'] !== undefined;
  let language = ranked[0]?.[0] || null;
  // Manifests decide when bytes cannot (no programming language counted, or a near tie between Python and JS).
  if (!language) language = hasPython ? 'Python' : hasNode ? 'JavaScript' : null;
  if (ranked.length > 1 && hasPython && !hasNode && ranked.some(([n]) => n === 'Python')) language = 'Python';
  const framework = language === 'Python' ? pythonFramework(`${files['requirements.txt'] || ''}\n${files['pyproject.toml'] || ''}`) || 'Python' : null;
  return { language, framework, breakdown: ranked.map(([name, bytes]) => ({ name, bytes })) };
}

module.exports = { chooseLanguage, pythonFramework, NOT_PROGRAMMING };
