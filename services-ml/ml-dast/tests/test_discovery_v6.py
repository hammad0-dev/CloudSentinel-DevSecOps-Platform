"""v6: endpoint discovery, budget plan and safety, end to end on two local fixture apps (tests/vuln_apps.py).

The model is a stand-in so that these tests check the scanner, not the model: it scores reflected XSS 0.999 when the payload comes
back unescaped, and SQL injection 0.9 when a new database error appears. 0.9 is under the 0.995 threshold of the shipped v4 model, which is
exactly the PHP test app's situation (0.938): the error-based SQL rule must carry that finding. A test with the real v4 model runs
when a model file is present (ML_DAST_TEST_MODEL, or models/release_v4/model.joblib next to the service)."""
import os
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pytest
from fastapi.testclient import TestClient

from dastml import CLASSES, safety
from dastml.detector import DastDetector
from dastml.features import FEATURE_NAMES_V3
from dastml.guards import BudgetExceeded, EndpointBudgetExceeded, GuardedClient, GuardError, TargetPolicy
from dastml.probe import lite_payloads, load_payloads, probe_cost, PAYLOADS_PATH
from vuln_apps import Clean, Fixture, Vulnerable

THRESHOLD = 0.995


class StandIn:
    def __init__(self, names):
        self.col = {n: i for i, n in enumerate(names)}

    def predict_proba(self, X):
        out = np.zeros((len(X), len(CLASSES)))
        out[:, 0] = 1.0
        for i, row in enumerate(X):
            # a tag payload (<svg onload=...>) that comes back raw is exploitable; a bare "javascript:..." string in a text node is not
            if row[self.col["payload_xss"]] >= 1 and row[self.col["family_tag"]] >= 1 and row[self.col["payload_raw_reflected"]] >= 1:
                out[i, CLASSES.index("CWE-79")], out[i, 0] = 0.999, 0.001
            elif row[self.col["sql_err_new"]] >= 1 and row[self.col["payload_sqli"]] >= 1:
                out[i, CLASSES.index("CWE-89")], out[i, 0] = 0.9, 0.1
        return out


@pytest.fixture
def vulnerable():
    app = Fixture(Vulnerable)
    yield app
    app.stop()


@pytest.fixture(scope="module")
def vuln_run():
    """One full scan of the vulnerable app, shared by the tests that only read its result (its ;sleep payloads make a scan take ~10 s)."""
    app, mp = Fixture(Vulnerable), pytest.MonkeyPatch()
    try:
        body, det = scan(mp, app)
        yield body, det, app
    finally:
        mp.undo()
        app.stop()


@pytest.fixture
def clean():
    app = Fixture(Clean)
    yield app
    app.stop()


NAMES = list(FEATURE_NAMES_V3) + ["payload_raw_reflected"]  # a feature of the row dict, used by the evidence text; the stand-in reads it


def detector(model=None):
    det = DastDetector(model or StandIn(NAMES), THRESHOLD, NAMES, {"name": "stand-in"})
    det.data_version, det.payloads_file = "v4", "payloads_v2.json"
    return det


def scan(monkeypatch, app, max_requests=1500, **extra):
    import app as service
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(app.port))
    monkeypatch.setenv("ML_DAST_RATE_PER_SEC", "2000")
    det = detector()
    monkeypatch.setattr(service, "DETECTOR", det)
    monkeypatch.setattr(service, "MODEL_INFO", {**service.MODEL_INFO, "status": "trained", "threshold": THRESHOLD})
    r = TestClient(service.app).post("/scan", json={"baseUrl": app.url, "maxPages": 50, "maxRequests": max_requests, **extra})
    assert r.status_code == 200, r.text
    return r.json(), det


def found(body):
    return {(f["cwe_id"], urlsplit(f["endpoint"]).path, f["param"], f["attack_type"]) for f in body["findings"]}


# ---------------------------------------------------------------------------------------------------- detection
def test_vulnerable_app_is_detected_per_cwe(vuln_run):
    body, det, _ = vuln_run
    got = found(body)
    for cwe, path, param, kind in [
        (79, "/search", "q", "reflected_xss"),
        (89, "/user", "id", "sql_injection"),          # the model scores 0.9 < 0.995: the error-based rule reports it
        (22, "/file", "name", "path_traversal"),
        (78, "/lookup", "host", "os_command_injection"),
        (601, "/go", "next", "open_redirect"),
        (79, "/guestbook", "author", "stored_xss"),
        (79, "/guestbook", "body", "stored_xss"),
        (352, "/guestbook", "", "csrf_heuristic"),
    ]:
        assert (cwe, path, param, kind) in got, (cwe, path, param, kind)
    sqli = next(f for f in body["findings"] if f["attack_type"] == "sql_injection")
    assert sqli["response_details"].startswith("[rule-based]") and sqli["confidence"] == 1.0 and sqli["severity"] == "HIGH" and "database error text" in sqli["response_details"]
    assert det.last_scan["points_unprobed"] == 0 and not det.last_scan["stopped"]
    assert not [f for f in body["findings"] if f["attack_type"] == "coverage_incomplete"]


def test_endpoints_that_are_linked_nowhere_are_found_through_openapi_and_sitemap(vuln_run):
    body, det, _ = vuln_run
    got = found(body)
    assert (79, "/api/items", "q", "reflected_xss") in got       # only /openapi.json lists it
    assert (79, "/legacy", "page", "reflected_xss") in got       # only /sitemap.xml lists it
    assert det.last_scan["well_known"]["points"] >= 1 and det.last_scan["well_known"]["urls"] >= 1


def test_the_sql_rule_does_not_duplicate_an_ml_finding(monkeypatch, vulnerable):
    import app as service
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(vulnerable.port))
    monkeypatch.setenv("ML_DAST_RATE_PER_SEC", "2000")

    class Confident(StandIn):
        def predict_proba(self, X):
            out = super().predict_proba(X)
            for i, row in enumerate(X):
                if row[self.col["sql_err_new"]] >= 1 and row[self.col["payload_sqli"]] >= 1:
                    out[i, CLASSES.index("CWE-89")], out[i, 0] = 0.999, 0.001
            return out
    det = detector(Confident(NAMES))
    monkeypatch.setattr(service, "DETECTOR", det)
    monkeypatch.setattr(service, "MODEL_INFO", {**service.MODEL_INFO, "status": "trained", "threshold": THRESHOLD})
    body = TestClient(service.app).post("/scan", json={"baseUrl": vulnerable.url, "maxRequests": 1500}).json()
    sqli = [f for f in body["findings"] if f["cwe_id"] == 89 and urlsplit(f["endpoint"]).path == "/user"]
    assert len(sqli) == 1 and not sqli[0]["response_details"].startswith("[rule-based]") and sqli[0]["confidence"] == pytest.approx(0.999)


def test_clean_app_has_no_blocking_findings(monkeypatch, clean):
    body, det = scan(monkeypatch, clean)
    bad = [f for f in body["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
    assert bad == [], bad
    assert [f for f in body["findings"] if f["severity"] == "LOW"] == []      # security headers, cookie flags and token are all present
    assert det.last_scan["points_found"] >= 5 and det.last_scan["points_unprobed"] == 0
    assert [f for f in body["findings"] if f["attack_type"] == "coverage_incomplete"] == []
    assert any(m == "POST" and p == "/guestbook" for m, p, _ in clean.state["log"]), "the guarded form was still exercised (with its token)"


# ---------------------------------------------------------------------------------------------------- safety
def test_destructive_links_and_forms_are_never_requested(vuln_run):
    body, det, vulnerable = vuln_run
    assert vulnerable.state["destructive_hits"] == []
    paths = vulnerable.paths()
    assert not {"/logout", "/admin/delete", "/danger"} & set(paths)
    assert vulnerable.state["cleared"] is False, "the 'Clear all messages' form was submitted"
    assert not any("action=clear" in raw for m, _, raw in vulnerable.state["log"] if m == "POST")
    assert det.last_scan["refused_unsafe"] >= 1
    assert any("Clear all messages" in s for s in det.last_scan["refused_unsafe_sample"])


def test_delete_put_and_patch_are_never_sent(monkeypatch, vuln_run, vulnerable):
    assert {m for m, _, _ in vuln_run[2].state["log"]} <= {"GET", "POST"}
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(vulnerable.port))
    client = GuardedClient(vulnerable.url, TargetPolicy.from_env())
    for method in ("DELETE", "PUT", "PATCH", "delete"):
        with pytest.raises(GuardError, match="never sent"):
            client.request(method, "/search?q=x")
    assert client.requests_sent == 0


def test_the_deny_list_covers_urls_parameters_buttons_and_default_values():
    assert safety.unsafe_path("/logout") and safety.unsafe_path("/admin/delete") and safety.unsafe_path("/api/clear-cache")
    assert safety.unsafe_path("/x", ["delete_all"]) and safety.unsafe_path("/x", ["reset"])
    assert not safety.unsafe_path("/search", ["q"]) and not safety.unsafe_path("/dropdown") and not safety.unsafe_path("/clearance")
    for text in ("Clear all messages", "Log out", "Sign out", "Remove", "Reset password", "Drop table"):
        assert safety.unsafe_text(text), text
    assert not safety.unsafe_text("Search") and not safety.unsafe_text("Post")
    assert safety.unsafe_form("/guestbook", ["Clear all messages"], [])
    assert safety.unsafe_form("/guestbook", [], [("action", "clear")]), "a hidden field whose default value is 'clear'"
    assert safety.unsafe_form("/x", [], [("delete", "1")])
    assert safety.unsafe_form("/account/delete", [], [])
    assert safety.unsafe_form("/guestbook", ["Post"], [("author", ""), ("body", "")]) is None


def test_guard_refuses_destructive_urls_and_parameter_names_for_an_unauthenticated_scan(monkeypatch, vulnerable):
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(vulnerable.port))
    client = GuardedClient(vulnerable.url, TargetPolicy.from_env())
    for url in ("/logout", "/admin/delete?id=1", "/search?delete=1"):
        with pytest.raises(GuardError, match="skip list"):
            client.request("GET", url)
    with pytest.raises(GuardError, match="skip list"):
        client.request("POST", "/guestbook", data={"clear": "1"})
    assert vulnerable.state["log"] == []
    monkeypatch.setenv("ML_DAST_SAFE_CRAWL", "off")
    assert TargetPolicy.from_env().safe is False


def test_an_off_origin_redirect_is_reported_from_its_header_and_never_fetched(monkeypatch, vulnerable):
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(vulnerable.port))
    client = GuardedClient(vulnerable.url, TargetPolicy.from_env())
    resp, _ = client.request("GET", "/go", params={"next": "//other.invalid/x"})
    assert resp.status_code == 302 and resp.headers["Location"] == "//other.invalid/x"
    assert client.requests_sent == 1


def test_only_the_given_staging_target_can_be_scanned(monkeypatch, vulnerable):
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(vulnerable.port))
    for url in ("http://a1b2c3-123.elb.ap-south-1.amazonaws.com", "http://203.0.113.9:32063", "https://example.com", "http://127.0.0.1:1"):
        with pytest.raises(GuardError):
            GuardedClient(url, TargetPolicy.from_env())
    import app as service
    r = TestClient(service.app).post("/scan", json={"baseUrl": "http://a1b2c3-123.elb.ap-south-1.amazonaws.com"})
    assert r.status_code in (400, 200)
    if r.status_code == 200:                                     # untrained service: nothing is sent at all
        assert r.json()["findings"] == []
    # a seed on another origin refuses the scan before any traffic
    monkeypatch.setattr(service, "DETECTOR", detector())
    r = TestClient(service.app).post("/scan", json={"baseUrl": vulnerable.url, "seedPaths": ["http://203.0.113.9/x"]})
    assert r.status_code == 400 and vulnerable.state["log"] == []


# ---------------------------------------------------------------------------------------------------- budget, caps
def test_a_small_budget_still_probes_every_point_and_runs_the_later_passes(monkeypatch, vulnerable):
    body, det = scan(monkeypatch, vulnerable, max_requests=520)
    cov = det.last_scan
    assert cov["requests"] <= 520 and cov["points_unprobed"] == 0 and cov["points_probed_reduced"] >= 1
    got = found(body)
    assert (601, "/go", "next", "open_redirect") in got and (89, "/user", "id", "sql_injection") in got
    assert (79, "/guestbook", "body", "stored_xss") in got and (352, "/guestbook", "", "csrf_heuristic") in got   # the held-back passes ran
    assert cov["requests_held_for_passes"] > 0


def test_a_budget_too_small_for_everything_says_so_instead_of_looking_clean(monkeypatch, vulnerable):
    body, det = scan(monkeypatch, vulnerable, max_requests=150)
    cov = det.last_scan
    assert cov["requests"] <= 150 and cov["points_unprobed"] > 0 and cov["unprobed"]
    notice = [f for f in body["findings"] if f["attack_type"] == "coverage_incomplete"]
    assert len(notice) == 1 and notice[0]["severity"] == "INFORMATIONAL" and notice[0]["cwe_id"] is None
    assert "were not tested" in notice[0]["response_details"] and "ML_DAST_MAX_REQUESTS" in notice[0]["solution"]
    assert body["coverage"]["points_unprobed"] == cov["points_unprobed"]


def test_one_endpoint_cannot_take_more_than_its_cap(monkeypatch, vulnerable):
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(vulnerable.port))
    monkeypatch.setenv("ML_DAST_RATE_PER_SEC", "2000")
    policy = TargetPolicy.from_env(max_requests_per_endpoint=5)
    client = GuardedClient(vulnerable.url, policy)
    for i in range(5):
        client.request("GET", f"/search?q={i}")
    with pytest.raises(EndpointBudgetExceeded):
        client.request("GET", "/search?q=6")
    client.request("GET", "/file?name=readme.txt")                 # another endpoint is unaffected
    client.hold(10)
    client.release()
    client.request("GET", "/search?q=7")                           # the follow-up passes get their own allowance
    assert GuardedClient.endpoint_key("/book/12/page/3") == "/book/{n}/page/{n}"


def test_the_endpoint_cap_in_a_scan_reports_the_endpoint_and_goes_on(monkeypatch, vulnerable):
    body, det = scan(monkeypatch, vulnerable, maxRequestsPerEndpoint=40)
    cov = det.last_scan
    assert cov["points_probed"] >= 3 and cov["points_probed_reduced"] == cov["points_probed"], cov   # each fits its cap with the reduced list
    assert "/guestbook.php" not in cov["endpoints_capped"] and "/guestbook" in cov["endpoints_capped"], cov   # a POST that redirects costs two per request
    assert [f for f in body["findings"] if f["attack_type"] == "coverage_incomplete"]
    assert max(vulnerable.paths().count(p) for p in set(vulnerable.paths())) <= 40 * 2


def test_the_time_cap_stops_the_scan(monkeypatch, vulnerable):
    monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(vulnerable.port))
    client = GuardedClient(vulnerable.url, TargetPolicy.from_env(max_seconds=0.0))
    with pytest.raises(BudgetExceeded, match="max_seconds"):
        client.request("GET", "/search?q=x")
    body, det = scan(monkeypatch, vulnerable, maxSeconds=120)      # a normal scan finishes well inside its limit
    assert det.last_scan["seconds"] < 120 and not det.last_scan["stopped"]


def test_the_crawl_depth_is_configurable(monkeypatch, vulnerable):
    _, shallow = scan(monkeypatch, vulnerable, maxDepth=0)
    _, deep = scan(monkeypatch, vulnerable, maxDepth=3)
    assert shallow.last_scan["max_depth"] == 0 and deep.last_scan["max_depth"] == 3
    assert shallow.last_scan["pages"] < deep.last_scan["pages"] and shallow.last_scan["points_found"] < deep.last_scan["points_found"]
    import app as service
    r = TestClient(service.app).post("/scan", json={"baseUrl": vulnerable.url, "maxDepth": 99})
    assert r.status_code == 422


# ---------------------------------------------------------------------------------------------------- units
def test_the_reduced_payload_list_keeps_pairs_and_every_class_and_costs_far_less():
    payloads = load_payloads(("CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-601"), PAYLOADS_PATH.parent / "payloads_v2.json")
    lite = lite_payloads(payloads)
    assert {p["class"] for p in lite} == {"CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-601"}
    assert not [p for p in lite if p.get("family") in ("time", "cmd_time")]
    pairs = {}
    for p in lite:
        if p.get("pair"):
            pairs.setdefault(p["pair"], []).append(p)
    assert pairs and all(len(v) == 2 for v in pairs.values()), "a boolean payload keeps its partner"
    assert probe_cost(lite) < probe_cost(payloads) / 3


def test_the_sql_error_rule_needs_two_payloads_and_a_clean_baseline():
    from dastml.rules import sql_error_disclosure
    payloads = [{"id": "e1", "class": "CWE-89", "family": "error"}, {"id": "e2", "class": "CWE-89", "family": "error"}, {"id": "b1", "class": "CWE-89", "family": "boolean"}]

    def rec(base_body, hits):
        return {"responses": [{"kind": "base1", "body": base_body}, {"kind": "base2", "body": base_body}, {"kind": "probe", "body": base_body},
                              *[{"kind": "payload", "payload_id": pid, "body": body, "value": f"v-{pid}"} for pid, body in hits]]}
    err = 'Database error: unrecognized token: "\'"'
    assert sql_error_disclosure(rec("ok", [("e1", err), ("e2", err)]), payloads)[0] is True
    assert sql_error_disclosure(rec("ok", [("e1", err), ("e2", "ok")]), payloads)[0] is False          # one payload is not enough
    assert sql_error_disclosure(rec("ok", [("e1", err), ("b1", err)]), payloads)[0] is False           # only error-family payloads count
    assert sql_error_disclosure(rec(err, [("e1", err), ("e2", err)]), payloads)[0] is False            # the error is already in the baseline


# ---------------------------------------------------------------------------------------------------- real model
def _real_model():
    here = Path(__file__).resolve().parents[1]
    for candidate in (os.environ.get("ML_DAST_TEST_MODEL"), str(here / "models/release_v4/model.joblib")):
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    return None


@pytest.mark.skipif(_real_model() is None, reason="the trained model is gitignored; set ML_DAST_TEST_MODEL or place models/release_v4/model.joblib")
def test_real_v4_model_on_the_fixture_apps(monkeypatch, vulnerable, clean):
    import joblib
    model = joblib.load(_real_model())
    monkeypatch.setenv("ML_DAST_RATE_PER_SEC", "2000")
    for app, expect_clean in ((vulnerable, False), (clean, True)):
        monkeypatch.setenv("ML_DAST_ALLOWED_PORTS", str(app.port))
        findings = model.scan(app.url, max_pages=50, max_requests=1500)
        blocking = [f for f in findings if f["severity"] in ("HIGH", "MEDIUM")]
        if expect_clean:
            assert blocking == []
        else:
            kinds = {(f["cwe_id"], urlsplit(f["endpoint"]).path) for f in blocking}
            assert {(22, "/file"), (78, "/lookup"), (601, "/go"), (89, "/user"), (79, "/guestbook")} <= kinds
