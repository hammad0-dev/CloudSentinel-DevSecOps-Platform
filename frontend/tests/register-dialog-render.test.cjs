const test = require('node:test'), assert = require('node:assert/strict'), path = require('node:path');
const { buildSync } = require('esbuild'), Module = require('node:module'), React = require('react'), { renderToStaticMarkup } = require('react-dom/server');
const built = buildSync({ entryPoints: [path.join(__dirname, '../src/pages/ProjectsPage.jsx')], bundle: true, platform: 'node', format: 'cjs', jsx: 'automatic', packages: 'external', write: false, logLevel: 'silent', define: { 'import.meta.env.VITE_API_BASE_URL': '"http://localhost"' } });
const mod = new Module(path.join(__dirname, 'compiled-projects.cjs'), module); mod.filename = path.join(__dirname, 'compiled-projects.cjs'); mod.paths = module.paths;
mod._compile(built.outputFiles[0].text, mod.filename);
const html = renderToStaticMarkup(React.createElement(mod.exports.RegisterDialog, { onClose() {}, onCreated() {} }));
const input = (name) => { const m = html.match(new RegExp(`<input[^>]*name="${name}"[^>]*>`)); assert.ok(m, `${name} input`); return m[0]; };
test('Register dialog: token input is not offered the saved login password', () => {
  const t = input('cs-github-pat');
  assert.match(t, /type="password"/); assert.match(t, /autoComplete="new-password"/i); assert.match(t, /data-lpignore="true"/); assert.match(t, /data-1p-ignore/);
});
test('Register dialog: URL input opts out of autofill and starts empty', () => {
  const u = input('cs-github-repository-url');
  assert.match(u, /type="url"/); assert.match(u, /autoComplete="off"/i); assert.match(u, /inputMode="url"/i); assert.match(u, /spellcheck="false"/i); assert.match(u, /autoCapitalize="off"/i);
  for (const n of ['cs-project-name', 'cs-github-repository-url', 'cs-github-pat']) assert.match(input(n), /value=""/);
  assert.match(html, /<form[^>]*autoComplete="off"/i);
  assert.equal(mod.exports.validateProject({ projectName: 'x', repositoryUrl: 'me@example.com' }).repositoryUrl, 'URL must look like https://github.com/owner/repository');
});
