"""Tests for the SOAR & Active Defense Mitigation Engine."""
import datetime as dt
import time
import pytest
from fastapi.testclient import TestClient

from backend.auth import create_access_token
from backend.server import app
from backend.soar import SOAREngine, generate_firewall_rules, PLAYBOOKS


@pytest.fixture(autouse=True)
def clean_soar():
    """Ensure a clean state for SOAR engine before each test."""
    from backend.soar import soar_engine
    with soar_engine._lock:
        soar_engine._quarantines.clear()
        soar_engine._history.clear()
        soar_engine._total_intercepted = 0
        soar_engine._next_id = 1
    yield


@pytest.fixture
def admin_client():
    token = create_access_token({"sub": "admin", "role": "admin", "name": "Admin Operator"})
    return TestClient(app, cookies={"pids_token": token})


@pytest.fixture
def analyst_client():
    token = create_access_token({"sub": "analyst", "role": "analyst", "name": "SOC Analyst"})
    return TestClient(app, cookies={"pids_token": token})


@pytest.fixture
def viewer_client():
    token = create_access_token({"sub": "viewer", "role": "viewer", "name": "Auditor"})
    return TestClient(app, cookies={"pids_token": token})


# ===================== UNIT TESTS =====================
def test_firewall_rule_generation():
    """Verify syntactic correctness of generated rules across platforms."""
    ip = "198.51.100.42"
    rules = generate_firewall_rules(ip, port=22, proto="tcp", severity="Critical", reason="SSH Brute Force")
    
    assert rules["target_ip"] == ip
    assert "iptables" in rules["rules"]
    assert "windows_firewall" in rules["rules"]
    assert "suricata_snort" in rules["rules"]
    assert "cisco_ios" in rules["rules"]
    assert "cloudflare_waf" in rules["rules"]
    assert "aws_nacl" in rules["rules"]

    # Check rule details
    ipt = rules["rules"]["iptables"]["apply"]
    assert f"-s {ip}" in ipt and "--dport 22" in ipt and "-j DROP" in ipt

    win = rules["rules"]["windows_firewall"]["apply"]
    assert f"-RemoteAddress {ip}" in win and "-Action Block" in win

    sur = rules["rules"]["suricata_snort"]["apply"]
    assert f"drop tcp {ip}" in sur and "sid:" in sur


def test_soar_engine_quarantine_lifecycle():
    """Test quarantine lease creation, status check, and expiration."""
    engine = SOAREngine()
    ip = "203.0.113.15"

    assert not engine.is_blocked(ip)

    # 1. Block IP for 10 seconds
    entry = engine.block_ip(ip, reason="Test PortScan", duration_s=10, severity="High", user="tester")
    assert entry["target_ip"] == ip
    assert entry["status"] == "ACTIVE"
    assert engine.is_blocked(ip)
    assert engine.get_stats()["active_quarantines"] == 1

    # 2. Intercept counter check
    assert engine.is_blocked(ip)
    assert engine.get_stats()["total_intercepted_flows"] == 2

    # 3. Release IP
    released = engine.release_ip(ip=ip, user="tester", reason="False positive verified")
    assert released is True
    assert not engine.is_blocked(ip)
    assert engine.get_stats()["active_quarantines"] == 0
    assert engine.get_stats()["historical_mitigations"] == 1


def test_quarantine_expiration():
    """Test that expired leases transition to EXPIRED automatically."""
    engine = SOAREngine()
    ip = "192.0.2.99"

    # Block for 1 second
    entry = engine.block_ip(ip, reason="Short test", duration_s=1, severity="Medium")
    assert engine.is_blocked(ip)

    # Artificially shift enacted and expires_at backwards in time
    with engine._lock:
        past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=10)).isoformat()
        engine._quarantines[ip]["expires_at"] = past

    # Calling audit or is_blocked should expire the lease
    assert not engine.is_blocked(ip)
    quarantines = engine.get_quarantines(include_history=True)
    expired = [q for q in quarantines if q["target_ip"] == ip and q["status"] == "EXPIRED"]
    assert len(expired) == 1


# ===================== API INTEGRATION TESTS =====================
def test_soar_quarantine_api_endpoints(analyst_client, viewer_client):
    """Test API endpoints for blocking, listing, and releasing."""
    ip = "185.220.101.5"

    # 1. Analyst blocks IP
    res = analyst_client.post("/api/soar/block", json={
        "ip": ip,
        "reason": "Suspected Tor exit node brute-forcing SSH",
        "duration_s": 1800,
        "severity": "Critical"
    })
    assert res.status_code == 200
    data = res.json()
    assert data["ok"] is True
    assert data["quarantine"]["target_ip"] == ip

    # 2. Viewer can view quarantines
    res = viewer_client.get("/api/soar/quarantine")
    assert res.status_code == 200
    q_data = res.json()
    assert q_data["ok"] is True
    active_ips = [q["target_ip"] for q in q_data["quarantines"] if q["status"] == "ACTIVE"]
    assert ip in active_ips

    # 3. Viewer CANNOT block (RBAC check -> 403 Forbidden)
    res = viewer_client.post("/api/soar/block", json={"ip": "1.2.3.4", "reason": "Unauthorized test"})
    assert res.status_code == 403

    # 4. Analyst fetches rules for the IP
    res = analyst_client.get(f"/api/soar/rules/{ip}?port=22&severity=Critical")
    assert res.status_code == 200
    rule_data = res.json()
    assert rule_data["target_ip"] == ip
    assert "iptables" in rule_data["rules"]

    # 5. Analyst releases IP
    res = analyst_client.post("/api/soar/release", json={"ip": ip, "reason": "Analyst cleared threat"})
    assert res.status_code == 200
    assert res.json()["ok"] is True

    # Check active list is now empty of this IP
    res = analyst_client.get("/api/soar/quarantine")
    active_ips = [q["target_ip"] for q in res.json()["quarantines"] if q["status"] == "ACTIVE"]
    assert ip not in active_ips


def test_soar_playbooks(analyst_client):
    """Test listing and executing SOAR response playbooks."""
    # 1. List playbooks
    res = analyst_client.get("/api/soar/playbooks")
    assert res.status_code == 200
    pbs = res.json()["playbooks"]
    assert len(pbs) >= 5
    pb01 = next(p for p in pbs if p["id"] == "PB-01")
    assert "SSH" in pb01["name"]

    # 2. Execute PB-01
    target_ip = "192.168.10.88"
    res = analyst_client.post("/api/soar/playbook/execute", json={
        "playbook_id": "PB-01",
        "target_ip": target_ip,
        "severity": "Critical",
        "port": 22
    })
    assert res.status_code == 200
    res_data = res.json()
    assert res_data["ok"] is True
    assert res_data["quarantine"]["target_ip"] == target_ip
    assert "rules" in res_data
    assert "iptables" in res_data["rules"]["rules"]
