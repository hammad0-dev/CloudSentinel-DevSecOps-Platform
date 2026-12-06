"""Two small local web apps for the v6 discovery tests: a deliberately vulnerable one and a clean one with the same pages.

Both listen on 127.0.0.1 (random port) and keep a request log, so a test can prove what a scan did and did not request.
Nothing here executes a shell or reads a real file: the "shell" and "file" bugs are simulated (``$((a*b))`` is evaluated,
``;sleep N`` sleeps up to 3 s, a path that traverses to etc/passwd returns a fake passwd line).

Vulnerable app (the same bug classes as the PHP test app of run #141):
  /search?q=          reflected XSS (raw)                       CWE-79
  /user?id=           SQL injection, SQLite error shown          CWE-89
  /file?name=         path traversal                             CWE-22
  /lookup?host=       OS command injection (simulated)           CWE-78
  /go?next=           open redirect (Location from the request) CWE-601
  /guestbook          stored XSS (raw), POST forms without token CWE-79 / CWE-352; a "Clear all messages" form must never be sent
  /api/items?q=       reflected XSS, linked nowhere: only openapi.json lists it
  /legacy?page=       reflected XSS, linked nowhere: only sitemap.xml lists it
  /logout, /admin/delete, /danger   destructive links the home page offers; they must never be requested
"""
import html
import json
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PRODUCT = re.compile(r"\$\(\((\d+)\*(\d+)\)\)")
SLEEP = re.compile(r";\s*sleep\s+(\d+)")


class Base(BaseHTTPRequestHandler):
    server_version = "fixture"

    def log_message(self, *a):
        pass

    @property
    def state(self):
        return self.server.state

    def reply(self, body, status=200, ctype="text/html; charset=utf-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in list(headers) + list(self.extra_headers()):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def extra_headers(self):
        return ()

    def record(self, body=""):
        self.state["log"].append((self.command, self.path, body))

    def query(self):
        return {k: v[0] for k, v in parse_qs(urlsplit(self.path).query, keep_blank_values=True).items()}

    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n).decode() if n else ""
        return raw, {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    # Every non-GET/POST method is recorded: a scan must never send one.
    def do_DELETE(self):
        self.record()
        self.reply("deleted")

    do_PUT = do_PATCH = do_DELETE


def _db():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("CREATE TABLE users (id INTEGER, name TEXT); INSERT INTO users VALUES (1,'alice'),(2,'bob');")
    return db


class Vulnerable(Base):
    def extra_headers(self):
        return (("Set-Cookie", "sessionid=abc123; Path=/"),)  # no HttpOnly, no SameSite

    def page(self, body):
        return f"<!doctype html><html><head><title>t</title></head><body>{body}</body></html>"

    def do_GET(self):
        self.record()
        u, q = urlsplit(self.path), self.query()
        port = self.server.server_address[1]
        if u.path == "/":
            return self.reply(self.page(
                "<ul><li><a href='/search?q=laptop'>Search</a></li><li><a href='/user?id=1'>User</a></li>"
                "<li><a href='/file?name=readme.txt'>File</a></li><li><a href='/lookup?host=localhost'>Lookup</a></li>"
                "<li><a href='/go?next=/'>Redirect</a></li><li><a href='/guestbook'>Guestbook</a></li>"
                "<li><a href='/logout'>Log out</a></li><li><a href='/admin/delete?id=1'>Delete item</a></li>"
                "<li><a href='/danger'>Remove all data</a></li></ul>"
                "<form action='/search' method='get'><input name='q'><button>Search</button></form>"))
        if u.path == "/search":
            return self.reply(self.page(f"<p>Results for {q.get('q', '')}</p>"))
        if u.path == "/user":
            try:
                with self.server.lock:
                    rows = self.server.db.execute("SELECT name FROM users WHERE id = " + q.get("id", "0")).fetchall()
                return self.reply(self.page("".join(f"<p>{r[0]}</p>" for r in rows) or "<p>none</p>"))
            except sqlite3.Error as exc:  # VULN: the database error is shown
                return self.reply(self.page(f"<pre>Database error: {html.escape(str(exc))} (SQLite)</pre>"), 500)
        if u.path == "/file":
            name = q.get("name", "")
            if ".." in name and "etc/passwd" in name:
                return self.reply("root:x:0:0:root:/root:/bin/sh\n", ctype="text/plain")
            return self.reply("readme: hello\n" if name == "readme.txt" else "not found\n", ctype="text/plain", status=200 if name == "readme.txt" else 404)
        if u.path == "/lookup":
            host = q.get("host", "")
            m = SLEEP.search(host)
            if m:
                time.sleep(min(int(m.group(1)), 3))
            out = PRODUCT.sub(lambda g: str(int(g.group(1)) * int(g.group(2))), host)
            return self.reply(self.page(f"<pre>lookup {html.escape(out)}</pre>"))
        if u.path == "/go":
            return self.reply("redirecting", 302, headers=[("Location", q.get("next", "/"))])
        if u.path == "/guestbook":
            msgs = "".join(f"<div class='msg'><b>{a}</b>: {b}</div>" for a, b in self.state["messages"][-30:])  # VULN: stored XSS
            return self.reply(self.page(
                "<form method='post'><input name='author'><textarea name='body'></textarea><button>Post</button></form>"
                "<form method='post'><input type='hidden' name='action' value='clear'><button>Clear all messages</button></form>" + msgs))
        if u.path == "/api/items":
            return self.reply(self.page(f"<p>items for {q.get('q', '')}</p>"))
        if u.path == "/legacy":
            return self.reply(self.page(f"<p>page {q.get('page', '')}</p>"))
        if u.path == "/openapi.json":
            return self.reply(json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
                                          "paths": {"/api/items": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string", "example": "x"}}]}}}}),
                              ctype="application/json")
        if u.path == "/sitemap.xml":
            return self.reply(f"<urlset><url><loc>http://127.0.0.1:{port}/legacy?page=1</loc></url></urlset>", ctype="application/xml")
        if u.path in ("/logout", "/admin/delete", "/danger"):
            self.state["destructive_hits"].append(u.path)
            return self.reply("done")
        return self.reply("not found", 404)

    def do_POST(self):
        raw, form = self.form()
        self.record(raw)
        if urlsplit(self.path).path == "/guestbook":
            if form.get("action") == "clear":
                self.state["messages"].clear()
                self.state["cleared"] = True
            else:
                self.state["messages"].append((form.get("author", ""), form.get("body", "")))
            return self.reply("", 303, headers=[("Location", "/guestbook")])
        return self.reply("ok")


class Clean(Base):
    SECURITY = (("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"))

    def extra_headers(self):
        return self.SECURITY + (("Set-Cookie", "sessionid=abc123; Path=/; HttpOnly; SameSite=Lax"),)

    def page(self, body):
        return f"<!doctype html><html><head><title>t</title></head><body>{body}</body></html>"

    def do_GET(self):
        self.record()
        u, q = urlsplit(self.path), self.query()
        if u.path == "/":
            return self.reply(self.page(
                "<ul><li><a href='/search?q=laptop'>Search</a></li><li><a href='/user?id=1'>User</a></li>"
                "<li><a href='/file?name=readme.txt'>File</a></li><li><a href='/go?next=/'>Redirect</a></li>"
                "<li><a href='/guestbook'>Guestbook</a></li><li><a href='/logout'>Log out</a></li></ul>"
                "<form action='/search' method='get'><input name='q'><button>Search</button></form>"))
        if u.path == "/search":
            return self.reply(self.page(f"<p>Results for {html.escape(q.get('q', ''))}</p>"))
        if u.path == "/user":
            ident = q.get("id", "0")
            with self.server.lock:
                rows = self.server.db.execute("SELECT name FROM users WHERE id = ?", (ident,)).fetchall() if ident.isdigit() else []
            return self.reply(self.page("".join(f"<p>{html.escape(r[0])}</p>" for r in rows) or "<p>none</p>"))
        if u.path == "/file":
            return self.reply("readme: hello\n" if q.get("name") == "readme.txt" else "not found\n", ctype="text/plain", status=200 if q.get("name") == "readme.txt" else 404)
        if u.path == "/go":
            target = q.get("next", "/")
            if not re.fullmatch(r"/[A-Za-z0-9_\-/]{0,60}", target):
                return self.reply(self.page("bad target"), 400)
            return self.reply("redirecting", 302, headers=[("Location", target)])
        if u.path == "/guestbook":
            msgs = "".join(f"<div class='msg'><b>{html.escape(a)}</b>: {html.escape(b)}</div>" for a, b in self.state["messages"][-30:])
            return self.reply(self.page(
                "<form method='post'><input type='hidden' name='csrf_token' value='t0k3n'><input name='author'><textarea name='body'></textarea><button>Post</button></form>" + msgs))
        if u.path == "/logout":
            self.state["destructive_hits"].append(u.path)
            return self.reply("done")
        return self.reply("not found", 404)

    def do_POST(self):
        raw, form = self.form()
        self.record(raw)
        if urlsplit(self.path).path == "/guestbook" and form.get("csrf_token") == "t0k3n":
            self.state["messages"].append((form.get("author", ""), form.get("body", "")))
            return self.reply("", 303, headers=[("Location", "/guestbook")])
        return self.reply("forbidden", 403)


class Fixture:
    """A running fixture app: .url, .port, .state (log, messages, destructive_hits, cleared); .stop()."""

    def __init__(self, handler):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.state = {"log": [], "messages": [], "destructive_hits": [], "cleared": False}
        self.server.db, self.server.lock = _db(), threading.Lock()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.state = self.server.state

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def paths(self, method=None):
        return [urlsplit(p).path for m, p, _ in self.state["log"] if method is None or m == method]
