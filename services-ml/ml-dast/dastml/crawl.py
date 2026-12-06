"""Same-origin crawler: discovers injection points (query, form, JSON and numeric path parameters).

All traffic goes through :class:`dastml.guards.GuardedClient`, so the allowlist, same-origin rule,
budgets, rate limit and skip list apply to every request. ``seeds`` add API endpoints that cannot
be discovered from HTML (single-page apps); each seed is an InjectionPoint description.
"""
import json
import re
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

from . import safety
from .guards import BudgetExceeded, EndpointBudgetExceeded, GuardError

NUMERIC_SEGMENT = re.compile(r"^\d{1,9}$")


@dataclass(frozen=True)
class InjectionPoint:
    method: str            # GET / POST
    path: str              # concrete path, e.g. /book/1
    param: str             # parameter name; for path params "{seg<i>}"
    location: str          # query | form | json | path
    params: tuple = ()     # all (name, value) pairs sent with the request (baseline values)
    template: str = ""     # path with the injected segment as {param}, for path params

    @property
    def key(self):
        return (self.method, self.template or self.path, self.param, self.location)


@dataclass
class _Form:
    action: str
    method: str
    fields: list = field(default_factory=list)
    buttons: list = field(default_factory=list)  # v5: submit button texts (destructive-action skip list)


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self._form = [], [], None
        # v5: link texts parallel to ``links`` (one entry per link), for the authenticated skip list
        self.link_texts, self._a, self._button = [], None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
            self.link_texts.append("")
            self._a = len(self.links) - 1
        elif tag == "form":
            self._form = _Form(a.get("action") or "", (a.get("method") or "get").upper())
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            if (a.get("type") or "").lower() not in ("submit", "button", "file", "image", "reset"):
                self._form.fields.append((a["name"], a.get("value") or ""))
        if self._form is not None:
            if tag == "button":
                self._button = len(self._form.buttons)
                self._form.buttons.append(a.get("value") or "")
            elif tag == "input" and (a.get("type") or "").lower() in ("submit", "button", "image"):
                self._form.buttons.append(a.get("value") or a.get("alt") or "")

    def handle_data(self, data):
        if self._a is not None:
            self.link_texts[self._a] += data
        if self._button is not None and self._form is not None:
            self._form.buttons[self._button] += data

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
            self._button = None
        elif tag == "a":
            self._a = None
        elif tag == "button":
            self._button = None


def points_from_url(url, method="GET"):
    parts = urlsplit(url)
    pairs = tuple(parse_qsl(parts.query, keep_blank_values=True))
    points = [InjectionPoint(method, parts.path, name, "query", pairs) for name, _ in pairs]
    segs = parts.path.split("/")
    for i, seg in enumerate(segs):
        if NUMERIC_SEGMENT.match(seg):
            template = "/".join(segs[:i] + ["{seg%d}" % i] + segs[i + 1:])
            points.append(InjectionPoint(method, parts.path, "{seg%d}" % i, "path", (("{seg%d}" % i, seg),), template))
    return points


def points_from_form(page_url, form):
    action = urljoin(page_url, form.action or page_url)
    parts = urlsplit(action)
    tokens = ("_csrf", "csrfmiddlewaretoken", "csrf_token")
    pairs = tuple((n, v if (v or n in tokens) else "test") for n, v in form.fields)
    loc = "form" if form.method == "POST" else "query"
    return [InjectionPoint(form.method, parts.path, name, loc, pairs) for name, _ in pairs if name not in tokens]


def crawl(client, start="/", seeds=(), max_depth=3, start_paths=(), forms_out=None, pages_out=None):
    """BFS over same-origin HTML pages. Returns (injection points, list of visited paths).

    ``start_paths`` are extra pages crawled at depth 0 (configured seed paths such as
    ``/search?q=x``); like every discovered link they go through ``client.check_url``, so an
    off-origin or skip-listed seed is never requested.

    v3 (optional): ``forms_out`` receives every form as {"page", "action", "method", "fields"} (token-only
    forms included; the CSRF heuristic needs them) and ``pages_out`` every visited HTML page as a
    path with its query string (the stored-XSS rule re-fetches these)."""
    seen, visited, points = set(), [], {}
    authed = getattr(client, "auth", None) is not None  # v5: a logged-in scan also uses the wider list of dastml.auth
    safe = bool(getattr(getattr(client, "policy", None), "safe", False))  # v6: the deny list applies to EVERY scan
    if authed:
        from .auth import destructive_text
    queue = deque([(start, 0)] + [(p, 0) for p in start_paths])
    for p in seeds:
        points.setdefault(p.key, p)
    while queue:
        url, depth = queue.popleft()
        try:
            url = client.check_url(url)
        except GuardError:
            continue
        norm = url.split("#")[0]
        if norm in seen:
            continue
        seen.add(norm)
        try:
            client.count_page()
            resp, _ = client.request("GET", norm)
        except BudgetExceeded:
            break
        except EndpointBudgetExceeded:
            continue
        except Exception:  # unreachable page: skip it, keep crawling
            continue
        visited.append(urlsplit(norm).path)
        for p in points_from_url(norm):
            points.setdefault(p.key, p)
        if "html" not in resp.headers.get("content-type", ""):
            continue
        parser = _Parser()
        try:
            parser.feed(resp.text[:500_000])
        except Exception:
            continue
        if pages_out is not None:
            parts = urlsplit(norm)
            pages_out.append(parts.path + ("?" + parts.query if parts.query else ""))
        for form in parser.forms:
            action = urlsplit(urljoin(norm, form.action or norm))
            if forms_out is not None:
                forms_out.append({"page": urlsplit(norm).path, "action": action.path, "method": form.method,
                                  "fields": [n for n, _ in form.fields]})
            if form.method not in ("GET", "POST"):
                continue
            if safe:
                reason = safety.unsafe_form(action.path, form.buttons, form.fields)
                if reason:  # never submitted or probed, not even with its baseline values (the CSRF heuristic only reads it)
                    client.refused_unsafe.append((f"{form.method} {action.path}", f"form skipped: {reason}"))
                    continue
            if authed and any(destructive_text(b) for b in form.buttons):
                continue
            for p in points_from_form(norm, form):
                try:
                    client.check_url(p.path)
                except GuardError:
                    continue
                points.setdefault(p.key, p)
        if depth < max_depth:
            for i, href in enumerate(parser.links):
                if href.startswith(("mailto:", "javascript:", "tel:")):
                    continue
                if authed and destructive_text(parser.link_texts[i]):
                    continue
                if safe and safety.unsafe_text(parser.link_texts[i]):
                    client.refused_unsafe.append((f"GET {href[:80]}", f"link skipped: text {parser.link_texts[i].strip()[:40]!r}"))
                    continue
                queue.append((urljoin(norm, href), depth + 1))
    return list(points.values()), visited


# ---- well-known seeds (v6) ------------------------------------------------------------------------------------------
# Pages that list endpoints the home page may not link: sitemap.xml and robots.txt (same-origin URLs only), and an OpenAPI /
# Swagger JSON document at a conventional path. At most WELL_KNOWN_REQUESTS GET requests, all through the guarded client
# (same origin, budget, skip list); a 404 is the normal answer and costs one request.
WELL_KNOWN_DOCS = ("/openapi.json", "/swagger.json", "/v3/api-docs")
WELL_KNOWN_PAGES = ("/sitemap.xml", "/robots.txt")
WELL_KNOWN_REQUESTS = len(WELL_KNOWN_DOCS) + len(WELL_KNOWN_PAGES)
_LOC = re.compile(r"<loc>\s*([^<\s]{1,500})\s*</loc>", re.I)
_ROBOTS = re.compile(r"^\s*(?:allow|sitemap)\s*:\s*(\S{1,500})", re.I | re.M)


def well_known_seeds(client, max_urls=30):
    """(url seeds, injection points) from the conventional documents. Never raises: a missing document is not an error."""
    urls, points = [], []
    for path in WELL_KNOWN_PAGES:
        try:
            resp, _ = client.request("GET", path)
        except BudgetExceeded:
            break
        except Exception:
            continue
        if resp.status_code != 200 or "html" in resp.headers.get("content-type", ""):
            continue  # a catch-all page that answers every path with HTML is not a sitemap
        for m in (_LOC.findall(resp.text[:200_000]) if path.endswith(".xml") else _ROBOTS.findall(resp.text[:50_000])):
            if "*" in m or m == "/":
                continue
            try:
                urls.append(client.check_url(m))
            except GuardError:
                continue  # off-origin, skip-listed or destructive: never requested
    for path in WELL_KNOWN_DOCS:
        try:
            resp, _ = client.request("GET", path)
        except BudgetExceeded:
            break
        except Exception:
            continue
        if resp.status_code != 200 or "json" not in resp.headers.get("content-type", "") or len(resp.content) > 2_000_000:
            continue
        try:
            spec = json.loads(resp.content)
        except ValueError:
            continue
        if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec):
            from .openapi import points_from_spec
            try:
                points += points_from_spec(spec)
            except Exception:
                pass
            break
    return list(dict.fromkeys(urls))[:max_urls], points
