"""CWE-79 guard (sastml/xssguard.py): a JavaScript unit that writes to the DOM only through safe sinks is "reviewed"
(downgraded); any dangerous sink, or a unit that cannot be parsed, keeps the finding."""
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient

import app as service
from sastml import CLASSES
from sastml.extract import extract
from sastml.xssguard import review

FIXTURES = Path(__file__).parent / "fixtures"


def verdicts(src, path="app.js"):
    """{unit name: verdict} for every unit of the file."""
    return {u.name: review("javascript", src, u)[0] for u in extract(path, src)}


def one(body, params="x"):
    return verdicts(f"function f({params}) {{\n{body}\n}}\n")["f"]


# ------------------------------------------------------------------------------------------------ safe ---
RENDER_TASKS = """function renderTasks(tasks) {
  list.replaceChildren();
  tasks.forEach(function (task) {
    const item = document.createElement('li');
    item.className = 'task' + (task.done ? ' done' : '');
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = Boolean(task.done);
    box.setAttribute('aria-label', 'Mark task as done');
    box.addEventListener('change', function () { toggleTask(task.id); });
    const title = document.createElement('span');
    title.className = 'title';
    title.textContent = task.title;
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.textContent = 'Delete';
    item.append(box, title, remove);
    list.appendChild(item);
  });
  counter.textContent = tasks.length + ' open';
  empty.hidden = tasks.length > 0;
}
"""
SAFE = {
    "renderTasks": RENDER_TASKS,
    "textcontent_concat": "function f(el, name) {\n  el.textContent = 'Hello, ' + name + '!';\n}\n",
    "textcontent_template": "function f(el, name) {\n  el.textContent = `Hello, ${name}`;\n}\n",
    "innertext": "function f(el, v) {\n  el.innerText = v;\n}\n",
    "createtextnode": "function f(parent, v) {\n  parent.appendChild(document.createTextNode('Name: ' + v));\n}\n",
    "classlist": "function f(el, on) {\n  el.classList.add('x');\n  el.classList.toggle('open', on);\n  el.textContent = 'ok';\n}\n",
    "value": "function f(input, v) {\n  input.value = v;\n}\n",
    "setattribute_const_name": "function f(el, v) {\n  el.setAttribute('data-id', v);\n  el.setAttribute('aria-label', 'Close');\n}\n",
    "href_constant": "function f() {\n  const a = document.createElement('a');\n  a.href = '/docs';\n  a.textContent = 'Docs';\n  document.body.append(a);\n}\n",
    "href_named_constant": "const DOCS = '/docs';\nfunction f() {\n  const a = document.createElement('a');\n  a.href = DOCS;\n  a.textContent = 'Docs';\n  document.body.append(a);\n}\n",
    "handler_function": "function f(btn) {\n  btn.onclick = function () { go(); };\n  btn.textContent = 'Go';\n}\n",
    "timer_function": "function tick(el) {\n  el.textContent = new Date().toLocaleTimeString();\n  setTimeout(() => tick(el), 1000);\n}\n",
    "replace_children": "function f(list, items) {\n  list.replaceChildren(...items);\n}\n",
}
# the line a model would flag is the first line of the unit: every case above is one function named f / renderTasks / tick
NAME = {"renderTasks": "renderTasks", "timer_function": "tick"}


@pytest.mark.parametrize("case", sorted(SAFE))
def test_safe_dom_units_are_reviewed(case):
    assert verdicts(SAFE[case])[NAME.get(case, "f")] == "safe-dom"


def test_the_real_taskboard_app_js_render_function_is_reviewed():
    src = (FIXTURES / "taskboard_app.js").read_text()
    out = verdicts(src)
    assert out["renderTasks"] == "safe-dom" and out["setTier"] == "safe-dom"
    # functions with no DOM write are not claimed safe by this guard: they stay "unknown" (finding kept)
    assert out["api"] == "unknown" and out["formatTime"] == "unknown"


# ---------------------------------------------------------------------------------------------- unsafe ---
UNSAFE = {
    "innerhtml_plus": "function f(el, name) {\n  el.innerHTML = '<b>' + name + '</b>';\n}\n",
    "innerhtml_template": "function f(el, name) {\n  el.innerHTML = `<b>${name}</b>`;\n}\n",
    "innerhtml_plus_equals": "function f(el, name) {\n  el.textContent = 'x';\n  el.innerHTML += name;\n}\n",
    "innerhtml_constant_still_kept": "function f(el) {\n  el.textContent = 'x';\n  el.innerHTML = '';\n}\n",
    "outerhtml": "function f(el, v) {\n  el.outerHTML = v;\n}\n",
    "computed_innerhtml": "function f(el, v) {\n  el['innerHTML'] = v;\n}\n",
    "insertadjacenthtml": "function f(el, v) {\n  el.insertAdjacentHTML('beforeend', v);\n}\n",
    "document_write": "function f(v) {\n  document.write(v);\n}\n",
    "document_writeln": "function f(v) {\n  document.writeln('<p>' + v);\n}\n",
    "eval": "function f(v) {\n  document.body.textContent = 'x';\n  eval(v);\n}\n",
    "new_function": "function f(v) {\n  document.body.textContent = 'x';\n  return new Function(v)();\n}\n",
    "timeout_string": "function f(v) {\n  document.body.textContent = 'x';\n  setTimeout('go(' + v + ')', 10);\n}\n",
    "interval_template": "function f(v) {\n  document.body.textContent = 'x';\n  setInterval(`go(${v})`, 10);\n}\n",
    "href_from_input": "function f(req) {\n  const a = document.createElement('a');\n  a.href = req.query.url;\n}\n",
    "src_from_variable": "function f(img, u) {\n  img.src = u;\n  img.alt = 'x';\n}\n",
    "action_from_variable": "function f(form, u) {\n  form.action = u;\n  form.textContent = 'x';\n}\n",
    "javascript_scheme_constant": "function f(a) {\n  a.href = 'javascript:alert(1)';\n  a.textContent = 'x';\n}\n",
    "setattribute_href_variable": "function f(a, u) {\n  a.setAttribute('href', u);\n  a.textContent = 'x';\n}\n",
    "setattribute_on_name": "function f(el, v) {\n  el.setAttribute('onclick', v);\n  el.textContent = 'x';\n}\n",
    "setattribute_on_name_constant_value": "function f(el) {\n  el.setAttribute('onmouseover', 'go()');\n  el.textContent = 'x';\n}\n",
    "setattribute_variable_name": "function f(el, n, v) {\n  el.setAttribute(n, v);\n  el.textContent = 'x';\n}\n",
    "handler_from_string": "function f(el, v) {\n  el.onclick = v;\n  el.textContent = 'x';\n}\n",
    "create_script": "function f(v) {\n  const s = document.createElement('script');\n  s.textContent = 'x';\n  document.head.append(s);\n}\n",
    "create_variable_tag": "function f(tag) {\n  document.body.append(document.createElement(tag));\n}\n",
    "jquery_html": "function f(v) {\n  $('#out').html(v);\n}\n",
    "jquery_append": "function f(v) {\n  $('#out').append(v);\n}\n",
    "html_text_concat_returned": "function f(el, name) {\n  el.textContent = 'x';\n  return '<li>' + name + '</li>';\n}\n",
    "html_template_returned": "function f(el, name) {\n  el.textContent = 'x';\n  return `<li>${name}</li>`;\n}\n",
    "response_send": "function f(req, res) {\n  res.send('<h1>' + req.query.name + '</h1>');\n}\n",
    "location_from_variable": "function f(u) {\n  document.body.textContent = 'x';\n  window.location = u;\n}\n",
    "dangerously_set": "function f(v) {\n  return { dangerouslySetInnerHTML: { __html: v } };\n}\n",
    "dom_parser": "function f(v) {\n  document.body.textContent = 'x';\n  const d = new DOMParser().parseFromString(v, 'text/html');\n}\n",
}


@pytest.mark.parametrize("case", sorted(UNSAFE))
def test_dangerous_sink_keeps_the_finding(case):
    assert verdicts(UNSAFE[case])["f"] == "unsafe"


def test_one_dangerous_sink_outweighs_many_safe_ones():
    src = RENDER_TASKS.replace("counter.textContent = tasks.length + ' open';", "counter.innerHTML = tasks.length + ' open';")
    assert verdicts(src)["renderTasks"] == "unsafe"


# -------------------------------------------------------------------------------------------- unknown ---
def test_unrecognized_units_keep_the_finding():
    assert one("return x + 1;") == "unknown"                                  # no DOM write at all
    assert one("fetch('/api').then(r => r.json());") == "unknown"              # network only
    assert one("el.foo = 1;", "el") == "unknown"                              # property that is not a recognized DOM sink
    assert verdicts("function f(el) { el.textContent = ", "broken.js").get("f", "unknown") in ("unknown", "unsafe")


def test_unit_that_does_not_parse_is_kept():
    src = "function f(el, v) {\n  el.textContent = 'x';\n  el.className = ;\n  el.append(\n}\n"
    out = verdicts(src)
    assert out and all(v != "safe-dom" for v in out.values())


def test_other_languages_are_not_judged():
    src = "def f(el):\n    el.textContent = 'x'\n"
    for u in extract("app.py", src):
        assert review("python", src, u)[0] == "unknown"


# ----------------------------------------------------------------------------------------------- service ---
class AlwaysXss:
    """Flags every unit as CWE-79 with 0.50 (the confidence the ensemble gave the real renderTasks)."""
    info = {"name": "stub"}

    def __init__(self, cwe="CWE-79"):
        self.cwe = cwe

    def predict_proba(self, codes, langs):
        out = np.zeros((len(codes), len(CLASSES)), dtype=np.float32)
        out[:, CLASSES.index(self.cwe)] = 0.50
        out[:, 0] = 0.50
        return out


@pytest.fixture
def xss(monkeypatch):
    monkeypatch.setattr(service, "MODEL", AlwaysXss())
    monkeypatch.setattr(service, "MODEL_INFO", {**service.MODEL_INFO, "status": "trained", "threshold": 0.5})


VULNERABLE = """const list = document.getElementById('task-list');
function renderTasks(tasks) {
  list.innerHTML = '';
  tasks.forEach(function (task) {
    list.innerHTML += '<li class="task">' + task.title + '</li>';
  });
}
function showMessage(text) {
  document.getElementById('message').textContent = text;
}
"""


def scan(files):
    return TestClient(service.app).post("/scan", json={"files": files}).json()["findings"]


def test_scan_downgrades_safe_dom_findings_and_keeps_dangerous_ones(xss):
    safe = (FIXTURES / "taskboard_app.js").read_text()
    found = {(f["file_path"], f["line_number"]): f for f in scan([{"path": "frontend/public/app.js", "content": safe}, {"path": "vuln.js", "content": VULNERABLE}])}
    render = found[("frontend/public/app.js", 45)]
    assert (render["severity"], render["reviewed"], render["rule"]) == ("INFO", "safe-dom", "javascript.xss.reviewed")
    assert render["message"].startswith("reviewed: safe DOM API (writes to the DOM only through")
    assert "Downgraded from HIGH to INFO" in render["message"] and "model confidence 0.50" in render["message"]
    assert render["confidence"] == pytest.approx(0.5)
    bad = found[("vuln.js", 2)]
    assert (bad["severity"], bad["rule"]) == ("HIGH", "javascript.xss") and "reviewed" not in bad
    assert found[("vuln.js", 8)]["reviewed"] == "safe-dom"   # the other function of that file only uses textContent


def test_scan_guard_can_be_switched_off(xss, monkeypatch):
    monkeypatch.setattr(service, "XSS_GUARD", False)
    findings = scan([{"path": "app.js", "content": (FIXTURES / "taskboard_app.js").read_text()}])
    assert findings and {f["severity"] for f in findings} == {"HIGH"} and not any("reviewed" in f for f in findings)


def test_guard_never_touches_other_cwes(monkeypatch):
    monkeypatch.setattr(service, "MODEL", AlwaysXss("CWE-89"))
    monkeypatch.setattr(service, "MODEL_INFO", {**service.MODEL_INFO, "status": "trained", "threshold": 0.5})
    findings = scan([{"path": "app.js", "content": (FIXTURES / "taskboard_app.js").read_text()}])
    assert findings and not any(f.get("reviewed") == "safe-dom" or f["rule"].endswith("xss.reviewed") for f in findings)


def test_env_switch_is_read_at_import():
    src = Path(service.__file__).read_text()
    assert 'ML_SAST_XSS_GUARD' in src and 'XSS_GUARD = os.environ.get("ML_SAST_XSS_GUARD", "on")' in src
