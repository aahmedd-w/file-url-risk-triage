import io
import json

from scanner.scoring import make, score, MALICIOUS, SUSPICIOUS
from tools import samples_lib as S


# ---------- scoring --------------------------------------------------------
def test_thresholds():
    assert score([make("t", "a", 10)])["verdict"] == "Clean"
    assert score([make("t", "a", 30)])["verdict"] == "Suspicious"
    assert score([make("t", "a", 70)])["verdict"] == "Malicious"


def test_score_is_capped_and_floored():
    assert score([make("t", "a", 80), make("t", "b", 80)])["risk_score"] == 100
    assert score([make("t", "a", -50)])["risk_score"] == 0


def test_forced_verdict_only_raises():
    r = score([make("t", "ioc", 5, force_verdict=MALICIOUS)])
    assert r["verdict"] == "Malicious" and r["risk_score"] >= 70
    r = score([make("t", "x", 90, force_verdict=SUSPICIOUS)])
    assert r["verdict"] == "Malicious"


def test_reasons_sorted_by_points():
    r = score([make("t", "small", 5), make("t", "big", 40)])
    assert r["reasons"] == ["big", "small"]


# ---------- storage --------------------------------------------------------
def test_store_and_search(service):
    a = service.scan_file("invoice.pdf", S.minimal_pe())
    service.scan_url("https://www.google.com/")
    assert service.store.get(a["id"])["target"] == "invoice.pdf"
    assert len(service.store.search(q=a["details"]["hashes"]["sha256"][:12])) == 1
    assert all(r["kind"] == "url" for r in service.store.search(kind="url"))
    assert service.store.stats()["Total"] == 2


# ---------- web app --------------------------------------------------------
def test_dashboard_pages(client):
    assert client.get("/").status_code == 200
    assert client.get("/history").status_code == 200
    assert client.get("/scan/999").status_code == 404


def test_upload_flow_and_exports(client):
    resp = client.post("/scan/file", data={"file": (io.BytesIO(S.minimal_pe()), "invoice.pdf")},
                       content_type="multipart/form-data")
    assert resp.status_code == 302
    detail = client.get(resp.headers["Location"])
    assert b"Extension spoofing" in detail.data
    scan_id = resp.headers["Location"].rstrip("/").split("/")[-1]
    assert client.get(f"/scan/{scan_id}/report.html").status_code == 200
    report = json.loads(client.get(f"/scan/{scan_id}/report.json").data)
    assert report["target"] == "invoice.pdf"
    csv_text = client.get("/history/export.csv").data.decode()
    assert csv_text.startswith("id,created_at") and "invoice.pdf" in csv_text


def test_url_form_and_api(client):
    assert client.post("/scan/url", data={"url": "http://c2-beacon.invalid/x"}).status_code == 302
    r = client.post("/api/scan/url", json={"url": "http://c2-beacon.invalid/x"})
    assert r.get_json()["verdict"] == "Malicious"
    assert client.post("/api/scan/url", json={}).status_code == 400


def test_html_is_escaped(client):
    client.post("/scan/url", data={"url": "http://x.example/<script>alert(1)</script>"})
    page = client.get("/history").data
    assert b"<script>alert(1)</script>" not in page
