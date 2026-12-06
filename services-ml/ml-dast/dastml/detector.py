"""DastDetector: the object stored in models/release/model.joblib and called by the ml-dast service.

scan(base_url, max_pages, max_requests) crawls the target, probes each discovered injection point with
the fixed payload list, featurizes every response and reports one finding per (endpoint, parameter,
class) whose highest model probability reaches the threshold. All traffic goes through
GuardedClient (allowlist, same origin, budgets, rate limit). When the request budget runs out the
scan stops and returns what it has; ``last_scan`` records coverage so callers can see it.
Optional ``seed_paths`` (extra start pages) and ``openapi_url`` (an OpenAPI document) widen the crawl
for apps whose endpoints are not linked from HTML; they pass the same guards as everything else.

v6 (every scan, no retraining): the request budget is planned instead of spent point by point. After the crawl the scan holds
back what the stored-XSS, CSRF and passive passes need, spreads the rest over the discovered points breadth first (one parameter
of every endpoint before a second parameter of any), and when the full payload list does not fit it probes the remaining points
with a reduced list (dastml.probe.lite_payloads) rather than not at all. Caps: ``max_requests_per_endpoint`` and ``max_seconds``.
Destructive links and forms are never followed or submitted, and DELETE / PUT / PATCH are never sent (dastml.safety). A scan that
could not test everything says so: ``last_scan`` lists the unprobed points and an INFORMATIONAL "coverage incomplete" finding is
added, so a partial scan never looks clean.

v3 detectors (data_version "v3") add two rule-based checks: stored XSS (dastml.stored: a marker is
written to POST/PUT form and JSON fields and the crawled pages are re-fetched; disable with
ML_DAST_STORED_XSS=0) and the CSRF heuristic (LOW, confidence 0.5). Writes go through the same
guarded client, so they only ever reach allowlisted targets.
"""
import os
import time
from urllib.parse import urljoin

import numpy as np

from . import CLASSES, safety
from .crawl import WELL_KNOWN_REQUESTS, crawl, well_known_seeds
from .guards import BudgetExceeded, EndpointBudgetExceeded, GuardedClient, GuardError, ProbeShareExhausted, TargetPolicy
from .probe import CORS_ORIGIN, PAYLOADS_PATH, lite_payloads, load_payloads, new_marker, point_rows, probe_cost, probe_point, snapshot
from .rules import active_findings, coverage_finding, csrf_findings, passive_findings, stored_xss_findings
from .stored import stored_pass

PAYLOADS_DIR = PAYLOADS_PATH.parent
RULE_CLASSES = ("CWE-78", "CWE-22", "CWE-601")  # deterministic rules in v2 detectors (dastml.rules), never ML

ALERTS = {
    "CWE-89": ("SQL Injection", "sql_injection", "HIGH", 89,
               "Use parameterized queries or an ORM query builder for every value from the request; never build SQL by string concatenation or formatting."),
    "CWE-79": ("Cross Site Scripting (Reflected)", "reflected_xss", "HIGH", 79,
               "Encode output for its context (HTML body, attribute, script) with the template engine's auto-escaping; validate input and set a Content-Security-Policy."),
}


def evidence(f, resp, base):
    parts = [f"status {resp['status']} (baseline {base['status']})"]
    if f["sql_err_new"]:
        parts.append("new SQL error signature in the response")
    if f["pair_present"] and f["pair_diff_over_noise"] > 0.5:
        parts.append(f"boolean true/false responses differ (similarity {f['pair_sim_true_false']:.2f})")
    if f["time_over_1s"]:
        parts.append(f"response delayed by {f['time_delta']:.2f}s")
    if f["payload_raw_reflected"]:
        ctx = next((c[4:] for c in ("ctx_text", "ctx_attr_dq", "ctx_attr_sq", "ctx_attr_unquoted", "ctx_script", "ctx_comment") if f[c]), "unknown")
        parts.append(f"payload reflected unencoded ({ctx} context, {resp['ctype'] or 'no content type'})")
    elif f["marker_reflected"]:
        parts.append("marker reflected, payload partly encoded")
    return "; ".join(parts)


class DastDetector:
    def __init__(self, model, threshold, feature_names, info, classes=("CWE-89", "CWE-79")):
        self.model, self.threshold, self.feature_names, self.info = model, float(threshold), list(feature_names), dict(info)
        self.classes = tuple(classes)
        self.last_scan = {}

    def scan(self, base_url, max_pages=50, max_requests=500, policy=None, seeds=(), threshold=None,
             seed_paths=(), openapi_url=None, auth=None, max_depth=3, max_seconds=None, max_requests_per_endpoint=None):
        """seed_paths: extra pages to crawl; openapi_url: same-origin OpenAPI/Swagger JSON whose
        GET/POST operations become injection points (dastml.openapi). Both go through the guards.

        auth (v5, optional): a dastml.auth.AuthConfig. The scan logs in first (dastml.auth.AuthError if
        it cannot), keeps the session for every pass, logs in again when it expires and refuses
        destructive actions. Without it the scan is the unauthenticated scan; features, model and
        threshold are the same either way.

        v6: max_depth (crawl depth, default 3), max_seconds (wall clock, default 300) and
        max_requests_per_endpoint (default 400, per phase) bound the scan; see the module docstring for the budget plan."""
        t = float(self.threshold if threshold is None else threshold)
        policy = policy or TargetPolicy.from_env()
        policy.max_pages, policy.max_requests = max_pages, max_requests
        if max_seconds:
            policy.max_seconds = float(max_seconds)
        if max_requests_per_endpoint:
            policy.max_requests_per_endpoint = int(max_requests_per_endpoint)
        max_depth = max(0, min(int(max_depth if max_depth is not None else 3), 8))
        session = None
        if auth is not None:
            from .auth import AuthSession
            session = AuthSession(auth)
        client = GuardedClient(base_url, policy, auth=session)  # raises GuardError for a refused target
        for path in seed_paths:
            client.check_url(path)  # an off-origin seed refuses the whole scan before any traffic
        if openapi_url:
            client.check_url(openapi_url)
        # v1 artifacts (pickled before v2) have neither attribute and keep the exact v1 behaviour.
        version = getattr(self, "data_version", "v1")
        v2, v3 = version in ("v2", "v3", "v4"), version in ("v3", "v4")  # v3 = v2 + stored XSS + CSRF heuristic; v4 scans like v3
        payload_path = PAYLOADS_DIR / getattr(self, "payloads_file", "payloads.json")
        payloads = load_payloads(tuple(self.classes) + (RULE_CLASSES if v2 else ()), payload_path)
        self.last_scan = {}  # errors from a previous scan must not leak into this one
        if session is not None:
            client.login()  # AuthError (no credentials in its message) refuses the scan
        seeds = list(seeds)
        if openapi_url:
            from .openapi import load_points
            seeds += load_points(client, openapi_url)
        start_paths = list(seed_paths) + ([session.landing] if session is not None and session.landing else [])
        well_known = {"urls": 0, "points": 0}
        if os.environ.get("ML_DAST_WELL_KNOWN", "1") != "0" and max_requests >= 20 * WELL_KNOWN_REQUESTS:
            wk_urls, wk_points = well_known_seeds(client)  # sitemap.xml, robots.txt, conventional OpenAPI paths
            start_paths += wk_urls
            seeds += wk_points
            well_known = {"urls": len(wk_urls), "points": len(wk_points)}
        forms, pages = ([], []) if v3 else (None, None)
        points, visited = crawl(client, "/", seeds=seeds, start_paths=start_paths, forms_out=forms, pages_out=pages, max_depth=max_depth)
        points = self._safe_points(client, points)
        ordered = self._breadth_first(points)
        headers = []  # header snapshots of the baselines (v2+), for the CSRF heuristic
        findings, probed, stopped = [], 0, None
        unprobed, capped, lite_points, plan = [], [], 0, []

        # Budget plan: hold back what the later passes need, then spread the rest over the points.
        reserve = self._reserve(points, pages or [], visited, v2, v3, max_requests - client.requests_sent, max_requests)
        client.hold(reserve)
        lite = lite_payloads(payloads)
        full_cost, lite_cost = probe_cost(payloads, v2), probe_cost(lite, v2)
        # Requests a probe really costs per payload request, by method: a POST that answers with a redirect (post/redirect/get)
        # costs two. Unknown until measured, so a POST starts at 2.
        factor = {"POST": 2.0}
        for idx, point in enumerate(ordered):
            available = max_requests - client.requests_sent - reserve
            remaining = len(ordered) - idx
            f = factor.get(point.method, 1.0)
            # what this endpoint may still receive: a point that does not fit its cap is probed with the reduced list
            endpoint_left = policy.max_requests_per_endpoint - client.endpoint_counts.get(client.endpoint_key(point.path), 0)
            if available >= full_cost * f and available / remaining >= full_cost * f and endpoint_left >= full_cost * f:
                use, tier = payloads, "full"
            elif available >= lite_cost * f and endpoint_left >= lite_cost * f:
                use, tier = lite, "lite"
            elif available >= lite_cost * f:
                capped.append(point.path)
                unprobed.append(self._label(point, "per-endpoint cap"))
                continue
            else:
                unprobed += [self._label(p, "request budget") for p in ordered[idx:]]
                break
            before = client.requests_sent
            try:
                rec = probe_point(client, point, use, v2=v2) if v2 else probe_point(client, point, use)
            except EndpointBudgetExceeded:
                capped.append(point.path)
                unprobed.append(self._label(point, "per-endpoint cap"))
                continue
            except ProbeShareExhausted:
                unprobed += [self._label(p, "request budget") for p in ordered[idx:]]
                break
            except BudgetExceeded as exc:
                stopped = str(exc)
                unprobed += [self._label(p, "scan stopped") for p in ordered[idx:]]
                break
            except GuardError:
                unprobed.append(self._label(point, "refused by a guard"))
                continue
            except Exception as exc:  # one broken endpoint must not abort the scan
                stopped = None
                self.last_scan.setdefault("errors", []).append(f"{point.method} {point.path}: {type(exc).__name__}")
                continue
            probed += 1
            factor[point.method] = max(1.0, (client.requests_sent - before) / probe_cost(use, v2))
            plan.append(f"{point.method} {point.template or point.path} [{point.param}] {tier} {client.requests_sent}")
            lite_points += tier == "lite"
            headers += [r for r in rec["responses"] if r.get("headers") is not None]
            endpoint = urljoin(base_url, point.path)[:500]
            rule_findings = active_findings(rec, use, base_url, endpoint) if v2 else []
            rows = [r for r in point_rows(rec, use) if r[0]["class"] in self.classes]
            ml_found = []
            if rows:
                X = np.array([[f[k] for k in self.feature_names] for _, _, f in rows], dtype=np.float32)
                proba = self.model.predict_proba(X)
                base = next(r for r in rec["responses"] if r["kind"] == "base1")
                for cls in self.classes:
                    ci = CLASSES.index(cls)
                    idx_rows = [i for i, (p, _, _) in enumerate(rows) if p["class"] == cls]
                    if not idx_rows:
                        continue
                    best = max(idx_rows, key=lambda i: proba[i, ci])
                    if proba[best, ci] < t:
                        continue
                    # Precedence (v2, documented): quote parity and timing also fire for shell quoting, so when
                    # the command-injection rule confirms CWE-78 on this parameter the SQLi score yields to it.
                    if cls == "CWE-89" and any(r["cwe_id"] == 78 for r in rule_findings):
                        continue
                    p, resp, f = rows[best]
                    alert, attack, severity, cwe, solution = ALERTS[cls]
                    ml_found.append({"alert": alert, "attack_type": attack, "severity": severity, "endpoint": endpoint,
                                     "method": point.method, "param": point.param[:200], "request_payload": resp["value"][:1000],
                                     "response_details": evidence(f, resp, base)[:1000], "cwe_id": cwe, "solution": solution,
                                     "confidence": round(float(proba[best, ci]), 4), **({"engine": "ml"} if v2 else {})})
            # The error-based SQL rule reports a point the model scored under its threshold; never twice for one parameter,
            # and never when the command-injection rule explains the same error text.
            if any(f["cwe_id"] == 89 for f in ml_found) or any(f["cwe_id"] == 78 for f in rule_findings):
                rule_findings = [f for f in rule_findings if f["cwe_id"] != 89]
            findings += rule_findings + ml_found
        client.release()
        stored_records = []
        if v3 and stopped is None and os.environ.get("ML_DAST_STORED_XSS", "1") != "0":
            # before the passive pass, which clears the session's cookies
            stored_records = stored_pass(client, points, pages, max_pages=20)
            findings += stored_xss_findings(stored_records, base_url)
            if any(r.get("stopped") for r in stored_records):
                stopped = "request budget reached during the stored-XSS pass"
        if v2 and stopped is None:
            passive, snaps = self._passive(client, visited, base_url, with_snaps=True)
            findings += passive
            if v3:
                findings += csrf_findings(forms, headers + snaps, base_url)
        refused = list(dict.fromkeys(client.refused_unsafe))
        incomplete = []
        if not points:
            incomplete.append("no injection point was discovered, so nothing was tested (the home page links no page with parameters and no form; "
                              "an API-only or JavaScript-rendered app needs an OpenAPI document or seed paths)")
        if unprobed:
            incomplete.append(f"{len(unprobed)} of {len(points)} injection points were not tested ({'; '.join(unprobed[:6])}{'; ...' if len(unprobed) > 6 else ''})")
        if stopped:
            incomplete.append(f"the scan stopped early: {stopped}; later passes (stored XSS, CSRF, passive checks) may not have run")
        if incomplete:
            findings.append(coverage_finding(base_url, ". ".join(incomplete) + f". Requests used: {client.requests_sent} of {max_requests}."))
        self.last_scan = {"pages": len(visited), "points_found": len(points), "points_probed": probed,
                          "points_unprobed": len(unprobed), **({"unprobed": unprobed[:20]} if unprobed else {}),
                          "points_probed_reduced": lite_points, "max_depth": max_depth, "plan": plan[:30],
                          **({"forms": len(forms), "stored_xss_fields_written": len(stored_records)} if v3 else {}),
                          "requests": client.requests_sent, "requests_held_for_passes": reserve, "seconds": round(time.monotonic() - client.started, 1),
                          "stopped": stopped, **({"endpoints_capped": sorted(set(capped))} if capped else {}),
                          **({"refused_unsafe": len(refused), "refused_unsafe_sample": [f"{a}: {b}" for a, b in refused[:10]]} if refused else {}),
                          **({"well_known": well_known} if well_known["urls"] or well_known["points"] else {}),
                          **({"errors": self.last_scan["errors"]} if "errors" in self.last_scan else {}),
                          **({"auth": {"logins": session.logins, "relogins": session.relogins}} if session is not None else {})}
        return findings

    # ---- v6 helpers -------------------------------------------------------------------------------------------------
    @staticmethod
    def _label(point, why):
        return f"{point.method} {point.template or point.path} [{point.param}] ({why})"

    @staticmethod
    def _safe_points(client, points):
        """Drop points whose route or parameter names a destructive action and any that would need a blocked method."""
        kept = []
        for p in points:
            if p.method.upper() in safety.BLOCKED_METHODS:
                continue
            if client.policy.safe and safety.unsafe_path(p.template or p.path, [p.param]):
                client.refused_unsafe.append((f"{p.method} {p.path}", "point skipped: destructive-action name"))
                continue
            kept.append(p)
        return kept

    @staticmethod
    def _breadth_first(points):
        """One parameter of every endpoint before a second parameter of any: a page with many fields cannot starve the rest."""
        rank, out = {}, []
        for i, p in enumerate(points):
            key = (p.method, p.template or p.path)
            out.append((rank.get(key, 0), i, p))
            rank[key] = rank.get(key, 0) + 1
        return [p for _, _, p in sorted(out, key=lambda x: (x[0], x[1]))]

    @staticmethod
    def _reserve(points, pages, visited, v2, v3, left, max_requests):
        """Requests to hold back for the stored-XSS pass (one submission plus one re-fetch of up to 20 pages per POST field) and
        the passive pass (up to 10 pages and the CORS request), with a margin; never more than 40% of the whole budget."""
        stored = sum(1 + min(len(pages), 20) for p in points if p.method == "POST" and p.location in ("form", "json")) if v3 and os.environ.get("ML_DAST_STORED_XSS", "1") != "0" else 0
        passive = (min(len(visited), 10) + 1) if v2 else 0
        need = int((stored + passive) * 1.1) + 2 if (stored or passive) else 0
        return max(0, min(need, int(0.4 * max_requests), max(left - 1, 0)))

    @staticmethod
    def _passive(client, visited, base_url, max_pages=10, with_snaps=False):
        """Rule-based passive checks (LOW/INFO) on up to 10 crawled pages, re-requested without the
        session's cookies so a cookie set on first visit is seen, plus one foreign-Origin request.
        Uses the same guarded client, so it counts against the scan's request budget."""
        client.session.cookies.clear()
        if getattr(client, "auth", None) is not None:
            client.auth.suspended = True  # v5: the passive pass stays cookie-less (pre-v5 semantics), no re-login
        snaps = []
        try:
            for path in list(dict.fromkeys(visited))[:max_pages]:
                resp, el = client.request("GET", path)
                snaps.append({"kind": "page", **snapshot(resp, el, headers=True)})
            origin = CORS_ORIGIN.replace("{M}", new_marker())
            resp, el = client.request("GET", "/", headers={"Origin": origin})
            snaps.append({"kind": "cors", "origin": origin, **snapshot(resp, el, headers=True)})
        except (BudgetExceeded, GuardError):
            pass
        except Exception:  # an unreachable page only shortens the passive pass
            pass
        found = passive_findings(snaps, base_url)
        return (found, snaps) if with_snaps else found
