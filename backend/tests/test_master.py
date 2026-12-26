from fastapi.testclient import TestClient
from app.main import app
import uuid

def auth():
    c = TestClient(app); e = f"m{uuid.uuid4().hex[:8]}@example.com"
    r = c.post("/api/auth/register", json={"name": "Master", "email": e, "password": "StrongPass123!"})
    assert r.status_code in (200, 201), r.text
    r = c.post("/api/auth/login", json={"email": e, "password": "StrongPass123!"})
    assert r.status_code == 200, r.text
    tok = r.json().get("access_token") or r.json().get("token")
    return c, {"Authorization": f"Bearer {tok}"}

def test_master_modules():
    c, h = auth()
    r = c.post("/api/scans/ip", json={"ip": "127.0.0.1"}, headers=h); assert r.status_code == 200, r.text
    assert r.json()["classification"] == "private"
    assert c.post("/api/scans/ip", json={"ip": "bad"}, headers=h).status_code == 422
    r = c.post("/api/scans/full", json={"url": "https://paypa1.example/login"}, headers=h); assert r.status_code == 200, r.text
    r = c.get("/api/dashboard/overview", headers=h); assert r.status_code == 200 and "score_method" in r.json()
    r = c.get("/api/alerts", headers=h); assert r.status_code == 200
    if r.json()["alerts"]:
        aid = r.json()["alerts"][0]["id"]
        assert c.patch(f"/api/alerts/{aid}", json={"status": "acknowledged"}, headers=h).json()["status"] == "acknowledged"
    r = c.post("/api/nova/chat", json={"message": "phishing kya hai?"}, headers=h); assert r.status_code == 200, r.text
    sid = r.json()["session_id"]
    assert c.get(f"/api/nova/conversations/{sid}", headers=h).json()["messages"]
    assert c.get("/api/news", headers=h).status_code == 200
    assert c.get("/api/threats", headers=h).status_code == 200
    assert c.post("/api/threats", json={"kind": "domain", "value": "evil.example"}, headers=h).status_code == 403
    assert c.post("/api/devices", json={"name": "Laptop", "os_info": "Linux"}, headers=h).status_code == 200
    assert c.post("/api/assets", json={"name": "Home", "scope": "192.168.1.0/24", "authorized": True}, headers=h).status_code == 200
    assert c.post("/api/assets", json={"name": "Bad", "scope": "nope"}, headers=h).status_code == 422
    r = c.post("/api/vulnerabilities", json={"asset": "srv", "software": "nginx", "version": "1.0", "cve_id": "CVE-2024-12345"}, headers=h)
    assert r.json()["severity"] == "potential"
    sim = c.get("/api/simulator", headers=h).json(); assert "TRAINING" in sim["label"]
    assert c.post("/api/simulator/answer", json={"scenario_id": 1, "choice": 1}, headers=h).json()["correct"] is True
    assert "type,subject" in c.get("/api/reports/scans.csv", headers=h).text
    assert c.get("/api/account/export", headers=h).status_code == 200
    # cross-user isolation
    c2, h2 = auth()
    assert c2.get(f"/api/nova/conversations/{sid}", headers=h2).status_code == 404
    assert c.delete(f"/api/nova/conversations/{sid}", headers=h).status_code == 204
