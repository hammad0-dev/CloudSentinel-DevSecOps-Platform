"""CWE-89 guard (sastml/sqlguard.py): constant or parameterized SQL is "reviewed" (downgraded); SQL built from
variables or request data keeps the finding. Python (ast) and JavaScript (tree-sitter)."""
import numpy as np
import pytest
from fastapi.testclient import TestClient

import app as service
from sastml import CLASSES
from sastml.extract import extract
from sastml.sqlguard import review


def verdicts(path, src):
    """{unit name: verdict} for every unit of the file."""
    lang = "python" if path.endswith(".py") else "javascript"
    return {u.name: review(lang, src, u)[0] for u in extract(path, src)}


# ------------------------------------------------------------------------------------------- Python ---
PY_SAFE = {
    "constant": ('def f(db):\n    db.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY)")\n', "constant"),
    "constant_concat": ('def f(db):\n    db.execute("SELECT id " "FROM t " + "ORDER BY id")\n', "constant"),
    "qmark": ('def f(db, name):\n    db.execute("SELECT * FROM t WHERE name = ?", (name,))\n', "parameterized"),
    "pyformat": ('def f(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id = %s", [uid])\n', "parameterized"),
    "named": ('def f(cur, uid):\n    cur.execute("SELECT * FROM t WHERE id = %(uid)s", {"uid": uid})\n', "parameterized"),
    "dollar": ('async def f(conn, uid):\n    return await conn.fetchrow("SELECT * FROM t WHERE id = $1", uid)\n', "parameterized"),
    "local_const": ('def f(db, q):\n    sql = "SELECT * FROM t WHERE name LIKE ?"\n    return db.execute(sql, (f"%{q}%",)).fetchall()\n', "parameterized"),
    "module_const": ('QUERY = "SELECT * FROM t WHERE id = ?"\n\ndef f(db, uid):\n    return db.execute(QUERY, (uid,))\n', "parameterized"),
    "dict_const": ('Q = {"list": "SELECT * FROM t"}\n\ndef f(db):\n    return db.execute(Q["list"])\n', "constant"),
    "sqlalchemy_text": ('from sqlalchemy import text\n\ndef f(s, uid):\n    return s.execute(text("SELECT * FROM t WHERE id = :uid"), {"uid": uid})\n', "parameterized"),
    "fstring_no_values": ('def f(db):\n    db.execute(f"SELECT 1")\n', "constant"),
}
PY_UNSAFE = {
    "concat": 'def f(db, request):\n    db.execute("SELECT * FROM t WHERE name = \'" + request.args["q"] + "\'")\n',
    "concat_via_var": 'def f(db, q):\n    sql = "SELECT * FROM t WHERE name = \'" + q + "\'"\n    db.execute(sql)\n',
    "fstring": 'def f(db, uid):\n    db.execute(f"SELECT * FROM t WHERE id = {uid}")\n',
    "format": 'def f(db, uid):\n    db.execute("SELECT * FROM t WHERE id = {}".format(uid))\n',
    "percent": 'def f(db, uid):\n    db.execute("SELECT * FROM t WHERE id = %s" % uid)\n',
    "augassign": 'def f(db, q):\n    sql = "SELECT * FROM t"\n    sql += " WHERE name = \'" + q + "\'"\n    db.execute(sql)\n',
    "built_then_helper": 'def f(q):\n    return run(f"DELETE FROM t WHERE id = {q}")\n',
}


@pytest.mark.parametrize("case", sorted(PY_SAFE))
def test_python_safe_cases_are_reviewed(case):
    src, want = PY_SAFE[case]
    assert verdicts("app.py", src)["f"] == want


@pytest.mark.parametrize("case", sorted(PY_UNSAFE))
def test_python_unsafe_cases_keep_the_finding(case):
    assert verdicts("app.py", PY_UNSAFE[case])["f"] == "unsafe"


def test_python_unknown_query_source_keeps_the_finding():
    assert verdicts("app.py", "def f(db, sql):\n    db.execute(sql)\n")["f"] == "unknown"           # parameter
    assert verdicts("app.py", "def f(db):\n    db.execute(build())\n")["f"] == "unknown"             # function result
    assert verdicts("app.py", "def f(x):\n    return x + 1\n")["f"] == "unknown"                      # no SQL call
    # A name reassigned from a non-constant anywhere in the function is not a constant.
    src = 'def f(db, q):\n    sql = "SELECT 1"\n    if q:\n        sql = q\n    db.execute(sql)\n'
    assert verdicts("app.py", src)["f"] == "unknown"


def test_python_one_unsafe_call_outweighs_safe_ones():
    src = ('def f(db, q):\n    db.execute("CREATE TABLE IF NOT EXISTS t (n TEXT)")\n'
           '    db.execute("SELECT * FROM t WHERE n = \'" + q + "\'")\n')
    assert verdicts("app.py", src)["f"] == "unsafe"


# --------------------------------------------------------------------------------------- JavaScript ---
JS_SAFE = {
    "constant": ("async function f(db) {\n  await db.query('CREATE TABLE IF NOT EXISTS t (id SERIAL PRIMARY KEY)');\n}\n", "constant"),
    "template_no_interp": ("async function f(db) {\n  await db.query(`SELECT id, name\n    FROM t ORDER BY id`);\n}\n", "constant"),
    "dollar": ("async function f(db, name) {\n  return db.query('INSERT INTO t (name) VALUES ($1)', [name]);\n}\n", "parameterized"),
    "qmark": ("function f(db, id, cb) {\n  db.query('SELECT * FROM t WHERE id = ?', [id], cb);\n}\n", "parameterized"),
    "pg_object": ("async function f(db, id) {\n  return db.query({ text: 'SELECT * FROM t WHERE id = $1', values: [id] });\n}\n", "parameterized"),
    "const_var": ("const LIST = 'SELECT * FROM t';\nasync function f(db) {\n  return db.query(LIST);\n}\n", "constant"),
    "frozen_object": ("const SQL = Object.freeze({ list: 'SELECT * FROM t', add: 'INSERT INTO t (n) VALUES ($1)' });\n"
                      "async function f(db, n) {\n  await db.query(SQL.list);\n  return db.query(SQL.add, [n]);\n}\n", "parameterized"),
    "sqlite_run": ("function f(db, n) {\n  db.run('INSERT INTO t (n) VALUES (?)', [n]);\n}\n", "parameterized"),
    "tagged": ("async function f(sql, id) {\n  return sql`SELECT * FROM t WHERE id = ${id}`;\n}\n", "parameterized"),
}
JS_UNSAFE = {
    "concat": "function f(db, req) {\n  db.query(\"SELECT * FROM t WHERE name = '\" + req.query.name + \"'\");\n}\n",
    "concat_via_var": "function f(db, req, res) {\n  const q = \"SELECT * FROM t WHERE name = '\" + req.query.name + \"'\";\n  db.query(q, (e, rows) => res.json(rows));\n}\n",
    "template": "async function f(db, id) {\n  return db.query(`SELECT * FROM t WHERE id = ${id}`);\n}\n",
    "template_via_var": "async function f(db, id) {\n  const sql = `DELETE FROM t WHERE id = ${id}`;\n  return db.query(sql);\n}\n",
    "plus_equals": "async function f(db, n) {\n  let sql = 'SELECT * FROM t';\n  sql += \" WHERE n = '\" + n + \"'\";\n  return db.query(sql);\n}\n",
    "concat_method": "async function f(db, n) {\n  return db.query('SELECT * FROM t WHERE n = '.concat(n));\n}\n",
}


@pytest.mark.parametrize("case", sorted(JS_SAFE))
def test_javascript_safe_cases_are_reviewed(case):
    src, want = JS_SAFE[case]
    assert verdicts("app.js", src)["f"] == want


@pytest.mark.parametrize("case", sorted(JS_UNSAFE))
def test_javascript_unsafe_cases_keep_the_finding(case):
    assert verdicts("app.js", JS_UNSAFE[case])["f"] == "unsafe"


def test_javascript_unknown_and_non_sql_calls():
    assert verdicts("app.js", "async function f(db, sql) {\n  return db.query(sql);\n}\n")["f"] == "unknown"
    # app.get('/path', ...) and child_process.exec are not SQL calls: nothing recognized -> unknown, finding kept.
    assert verdicts("app.js", "function f(app, cp, cmd) {\n  app.get('/items', h);\n  cp.exec(cmd);\n}\n")["f"] == "unknown"
    # A mutable (non-frozen, written) object is not trusted.
    src = "const SQL = { list: 'SELECT * FROM t' };\nSQL.list = process.argv[2];\nasync function f(db) {\n  return db.query(SQL.list);\n}\n"
    assert verdicts("app.js", src)["f"] == "unknown"


# --------------------------------------------------------------------------------------- service ---
class AlwaysSqli:
    """Flags every unit as CWE-89 with 0.72 (what the ensemble did on the clean Express+pg app)."""
    info = {"name": "stub"}

    def predict_proba(self, codes, langs):
        out = np.zeros((len(codes), len(CLASSES)), dtype=np.float32)
        out[:, CLASSES.index("CWE-89")] = 0.72
        out[:, 0] = 0.28
        return out


@pytest.fixture
def sqli(monkeypatch):
    monkeypatch.setattr(service, "MODEL", AlwaysSqli())
    monkeypatch.setattr(service, "MODEL_INFO", {**service.MODEL_INFO, "status": "trained", "threshold": 0.5})


CLEAN_JS = """const express = require('express');
const app = express();
async function ensureTable(db) {
  await db.query(
    'CREATE TABLE IF NOT EXISTS items (id SERIAL PRIMARY KEY, name TEXT NOT NULL)'
  );
}
app.post('/items', async (req, res) => {
  const result = await db.query('INSERT INTO items (name) VALUES ($1) RETURNING id', [req.body.name]);
  res.json(result.rows[0]);
});
app.get('/users', (req, res) => {
  const q = "SELECT * FROM users WHERE name = '" + req.query.name + "'";
  db.query(q, (err, rows) => res.json(rows));
});
"""


def test_scan_downgrades_reviewed_findings_and_keeps_unsafe_ones(sqli):
    client = TestClient(service.app)
    found = {f["line_number"]: f for f in client.post("/scan", json={"files": [{"path": "server.js", "content": CLEAN_JS}]}).json()["findings"]}
    ensure, insert, users = found[3], found[8], found[12]
    assert (ensure["severity"], ensure["reviewed"], ensure["rule"]) == ("INFO", "constant", "javascript.sql-injection.reviewed")
    assert ensure["message"].startswith("reviewed: constant (constant SQL; 1 SQL call with a constant query;")
    assert "Downgraded from CRITICAL to INFO" in ensure["message"] and "model confidence 0.72" in ensure["message"]
    assert (insert["severity"], insert["reviewed"]) == ("INFO", "parameterized")
    assert insert["message"].startswith("reviewed: parameterized")
    assert (users["severity"], users["rule"]) == ("CRITICAL", "javascript.sql-injection") and "reviewed" not in users
    assert ensure["confidence"] == pytest.approx(0.72)


def test_scan_guard_can_be_switched_off(sqli, monkeypatch):
    monkeypatch.setattr(service, "SQL_GUARD", False)
    client = TestClient(service.app)
    findings = client.post("/scan", json={"files": [{"path": "server.js", "content": CLEAN_JS}]}).json()["findings"]
    assert {f["severity"] for f in findings} == {"CRITICAL"} and not any("reviewed" in f for f in findings)


def test_guard_never_touches_other_cwes(monkeypatch):
    class Xss(AlwaysSqli):
        def predict_proba(self, codes, langs):
            out = super().predict_proba(codes, langs)
            out[:, CLASSES.index("CWE-89")], out[:, CLASSES.index("CWE-79")] = 0.0, 0.72
            return out
    monkeypatch.setattr(service, "MODEL", Xss())
    monkeypatch.setattr(service, "MODEL_INFO", {**service.MODEL_INFO, "status": "trained", "threshold": 0.5})
    findings = TestClient(service.app).post("/scan", json={"files": [{"path": "server.js", "content": CLEAN_JS}]}).json()["findings"]
    assert findings and all(f["severity"] == "HIGH" and "reviewed" not in f for f in findings)
