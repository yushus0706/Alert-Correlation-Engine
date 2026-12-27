from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Configure isolated test env BEFORE importing app modules
os.environ["APP_ENV"] = "test"
os.environ["JWT_SECRET_KEY"] = "test-secret-key-at-least-32-characters-long"
os.environ["DATABASE_URL"] = "sqlite:////tmp/test_soc_triage.sqlite"
os.environ["RATE_LIMIT_LOGIN"] = "6/minute"

from app.correlator import correlate_alerts, rescore_stories
from app.main import app
from app.pipeline import engine_state
from app.schemas import ScoreWeights
from app.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, sanitize_text


@pytest.fixture(scope="module")
def client():
    if Path("/tmp/test_soc_triage.sqlite").exists():
        Path("/tmp/test_soc_triage.sqlite").unlink()
    with TestClient(app) as tc:
        yield tc
    if Path("/tmp/test_soc_triage.sqlite").exists():
        Path("/tmp/test_soc_triage.sqlite").unlink()


def _login_as(client: TestClient, role: str) -> str:
    res = client.post(f"/api/auth/demo-login/{role}")
    assert res.status_code == 200, res.text
    token = res.cookies.get(CSRF_COOKIE_NAME)
    assert token, "CSRF cookie must be set on login"
    return token


def test_security_headers_present(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert "strict-origin-when-cross-origin" in res.headers.get("referrer-policy", "")
    assert "content-security-policy" in res.headers
    assert "permissions-policy" in res.headers


def test_unauthenticated_rejected_401(client: TestClient) -> None:
    client.cookies.clear()
    for path in ("/api/alerts/raw", "/api/stories", "/api/benchmarks", "/api/auth/me"):
        res = client.get(path)
        assert res.status_code == 401, f"Expected 401 for {path}, got {res.status_code}"


def test_csv_formula_sanitization() -> None:
    assert sanitize_text("=CMD|' /C calc'!A0").startswith("'")
    assert sanitize_text("192.168.10.1\x00\n") == "192.168.10.1"


def test_correlation_math_and_multistage_bonus() -> None:
    alerts = [
        # Stealthy 3-stage campaign (6 alerts)
        *[
            {
                "alert_id": f"M-{i}",
                "flow_id": f"fm-{i}",
                "timestamp": f"2026-12-26 10:0{i}:00",
                "source_ip": "185.220.101.10",
                "source_port": 44000 + i,
                "destination_ip": "192.168.10.50",
                "destination_port": port,
                "protocol": "TCP",
                "alert_type": atype,
                "mitre_tactic": tac,
                "confidence": 0.92,
                "severity": "high",
                "is_true_positive": True,
                "campaign_id": "C1",
                "top_features": [],
            }
            for i, (atype, tac, port) in enumerate(
                [
                    ("PortScan", "Reconnaissance", 22),
                    ("SSH-Patator", "Credential Access", 22),
                    ("Bot", "Command & Control", 443),
                    ("Infiltration", "Exfiltration", 5432),
                ]
            )
        ],
        # Noisy single-tactic DoS flood (200 alerts in a different time window)
        *[
            {
                "alert_id": f"D-{i}",
                "flow_id": f"fd-{i}",
                "timestamp": f"2026-12-26 12:00:{i % 60:02d}",
                "source_ip": "203.0.113.9",
                "source_port": 50000 + i,
                "destination_ip": "192.168.10.80",
                "destination_port": 80,
                "protocol": "TCP",
                "alert_type": "DoS/DDoS",
                "mitre_tactic": "Impact",
                "confidence": 0.90,
                "severity": "high",
                "is_true_positive": True,
                "campaign_id": "C2",
                "top_features": [],
            }
            for i in range(200)
        ],
    ]

    stories = correlate_alerts(alerts, ScoreWeights())
    assert len(stories) == 2
    assert stories[0]["dominant_campaign"] == "C1", "Multi-stage campaign must outrank single-tactic DoS by default"
    rb = stories[0]["risk_breakdown"]
    expected_sum = round(
        rb["base_severity_points"]
        + rb["stage_progression_points"]
        + rb["blast_radius_points"]
        + rb["volume_points"],
        1,
    )
    assert abs(expected_sum - rb["total_score"]) <= 0.2

    # When analyst flips sliders heavily to Volume, noisy DoS jumps ahead
    vol_heavy = ScoreWeights(severity=0.0, stage_progression=0.0, blast_radius=0.0, volume=1.0)
    rescored = rescore_stories(stories, vol_heavy)
    assert rescored[0]["dominant_campaign"] == "C2"


def test_rbac_analyst_blocked_from_admin_routes(client: TestClient) -> None:
    csrf = _login_as(client, "analyst")
    headers = {CSRF_HEADER_NAME: csrf}

    # Analyst CAN read
    stories_res = client.get("/api/stories")
    assert stories_res.status_code == 200
    story_id = stories_res.json()["stories"][0]["story_id"]

    assert client.get(f"/api/stories/{story_id}").status_code == 200
    assert client.get("/api/alerts/raw?page=1&page_size=20").status_code == 200
    assert client.get("/api/benchmarks").status_code == 200

    # Analyst CANNOT rescore, triage, upload CSV, or view audit log (403)
    assert client.post("/api/stories/rescore", json={"severity": 0.4, "stage_progression": 0.3, "blast_radius": 0.2, "volume": 0.1}, headers=headers).status_code == 403
    assert client.post(f"/api/stories/{story_id}/triage", json={"action": "escalate", "note": "nope"}, headers=headers).status_code == 403
    assert client.post("/api/upload/csv", files={"file": ("bad.csv", b"a,b\n1,2\n", "text/csv")}, headers=headers).status_code == 403
    assert client.get("/api/audit").status_code == 403


def test_csrf_rejection_on_state_changing_routes(client: TestClient) -> None:
    _login_as(client, "admin")
    story_id = client.get("/api/stories").json()["stories"][0]["story_id"]

    # Missing X-CSRF-Token header -> 403
    res_missing = client.post(f"/api/stories/{story_id}/triage", json={"action": "escalate", "note": "no csrf"})
    assert res_missing.status_code == 403

    # Mismatched X-CSRF-Token header -> 403
    res_bad = client.post(
        f"/api/stories/{story_id}/triage",
        json={"action": "escalate", "note": "wrong csrf"},
        headers={CSRF_HEADER_NAME: "forged-token"},
    )
    assert res_bad.status_code == 403


def test_admin_triage_rescore_stix_and_validation(client: TestClient) -> None:
    csrf = _login_as(client, "admin")
    headers = {CSRF_HEADER_NAME: csrf}
    stories = client.get("/api/stories").json()["stories"]
    assert len(stories) >= 5
    story_id = stories[0]["story_id"]

    # Out-of-bounds weight -> 422
    bad_w = client.post(
        "/api/stories/rescore",
        json={"severity": 5.0, "stage_progression": 0.3, "blast_radius": 0.2, "volume": 0.1},
        headers=headers,
    )
    assert bad_w.status_code == 422

    # All-zero weights -> 422
    zero_w = client.post(
        "/api/stories/rescore",
        json={"severity": 0.0, "stage_progression": 0.0, "blast_radius": 0.0, "volume": 0.0},
        headers=headers,
    )
    assert zero_w.status_code == 422

    # Valid rescore -> 200
    ok_w = client.post(
        "/api/stories/rescore",
        json={"severity": 0.3, "stage_progression": 0.35, "blast_radius": 0.2, "volume": 0.15},
        headers=headers,
    )
    assert ok_w.status_code == 200

    # Escalate + verify persistence
    t_res = client.post(
        f"/api/stories/{story_id}/triage",
        json={"action": "escalate", "note": "Confirmed lateral movement"},
        headers=headers,
    )
    assert t_res.status_code == 200
    assert t_res.json()["status"] == "escalated"

    # Export STIX JSON
    stix_res = client.post(
        f"/api/stories/{story_id}/triage",
        json={"action": "export_stix", "note": ""},
        headers=headers,
    )
    assert stix_res.status_code == 200
    assert stix_res.json()["stix_bundle"]["spec_version"] == "2.1"

    # Reopen so demo state stays clean
    client.post(f"/api/stories/{story_id}/triage", json={"action": "reopen", "note": ""}, headers=headers)

    # Audit log readable by admin
    audit_res = client.get("/api/audit")
    assert audit_res.status_code == 200
    assert len(audit_res.json()) >= 2


def test_invalid_csv_upload_rejected(client: TestClient) -> None:
    csrf = _login_as(client, "admin")
    headers = {CSRF_HEADER_NAME: csrf}

    # Wrong extension -> 400
    res_ext = client.post(
        "/api/upload/csv",
        files={"file": ("../../etc/passwd.txt", b"not a csv", "text/plain")},
        headers=headers,
    )
    assert res_ext.status_code == 400

    # Wrong MIME type -> 415
    res_mime = client.post(
        "/api/upload/csv",
        files={"file": ("flows.csv", b"a,b\n1,2\n", "application/json")},
        headers=headers,
    )
    assert res_mime.status_code == 415

    # Missing required CIC-IDS2017 headers -> 400
    res_hdr = client.post(
        "/api/upload/csv",
        files={"file": ("flows.csv", b"foo,bar,baz\n1,2,3\n", "text/csv")},
        headers=headers,
    )
    assert res_hdr.status_code == 400


def test_benchmarks_values(client: TestClient) -> None:
    _login_as(client, "analyst")
    res = client.get("/api/benchmarks")
    assert res.status_code == 200
    data = res.json()
    assert data["compression_ratio_pct"] > 95.0
    assert data["total_alerts_emitted"] > data["total_stories"]
    assert data["false_positive_alerts"] >= 0
    assert len(data["confusion_matrix"]["labels"]) >= 2
    assert len(data["recall_curve"]) == 10


def test_sample_csv_download_and_validation(client: TestClient) -> None:
    client.cookies.clear()
    assert client.get("/api/dataset/sample-csv?scenario=apt").status_code == 401

    _login_as(client, "analyst")
    assert client.get("/api/dataset/sample-csv?scenario=../../etc/passwd").status_code == 422

    res = client.get("/api/dataset/sample-csv?scenario=apt")
    assert res.status_code == 200
    assert "text/csv" in res.headers.get("content-type", "")
    assert "cic_ids2017_apt_campaign.csv" in res.headers.get("content-disposition", "")
    header = {col.strip() for col in res.text.splitlines()[0].split(",")}
    assert {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label"}.issubset(header)


def test_login_rate_limiting_429(client: TestClient) -> None:
    statuses = []
    for _ in range(8):
        res = client.post("/api/auth/login", json={"username": "bad", "password": "wrong"})
        statuses.append(res.status_code)
    assert 429 in statuses, f"Expected 429 rate limit on login burst, got {statuses}"
