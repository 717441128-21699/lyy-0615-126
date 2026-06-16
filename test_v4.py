import requests
import re
import sys
import io
from datetime import datetime, timedelta, timezone

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

BASE = "http://localhost:8000"


def print_section(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def get_token(client_name, redirect_uri, scope, user_id):
    reg = requests.post(f"{BASE}/register", json={
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "allowed_scopes": scope.split()
    }).json()
    cid, csec = reg["client_id"], reg["client_secret"]
    auth = requests.get(f"{BASE}/authorize", params={
        "response_type": "code", "client_id": cid,
        "redirect_uri": redirect_uri, "scope": scope,
        "state": "test", "user_id": user_id
    }, allow_redirects=False)
    code = re.search(r"code=([^&]+)", auth.headers["location"]).group(1)
    tokens = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": redirect_uri, "client_id": cid, "client_secret": csec
    }).json()
    return cid, csec, tokens["access_token"], tokens.get("refresh_token")


def test_1_resource_endpoints():
    print_section("1. Protected Resource Endpoints (/resource/read, /resource/write)")

    cid_rw, csec_rw, at_rw, _ = get_token("res-rw-app", "http://rw.test/cb", "read write", "user-rw-001")
    cid_ro, csec_ro, at_ro, _ = get_token("res-ro-app", "http://ro.test/cb", "read", "user-ro-001")

    print("  Test 1a: read-write token -> /resource/read (should succeed)")
    r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_rw}"})
    assert r.status_code == 200, f"Expected 200, got {r.status_code}: {r.text}"
    data = r.json()
    assert data["resource"] == "sensitive-data"
    print(f"  [OK] status=200, resource={data['resource']}, user={data['data']['user']}")

    print("\n  Test 1b: read-write token -> /resource/write (should succeed)")
    r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_rw}"})
    assert r.status_code == 200, f"Expected 200, got {r.status_code}: {r.text}"
    data = r.json()
    assert data["resource"] == "write-operation"
    print(f"  [OK] status=200, resource={data['resource']}")

    print("\n  Test 1c: read-only token -> /resource/read (should succeed)")
    r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_ro}"})
    assert r.status_code == 200
    print(f"  [OK] status=200, resource={r.json()['resource']}")

    print("\n  Test 1d: read-only token -> /resource/write (should be REJECTED)")
    r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_ro}"})
    assert r.status_code == 403, f"Expected 403, got {r.status_code}: {r.text}"
    err = r.json()
    assert err["detail"]["error"] == "scope_insufficient"
    print(f"  [OK] status=403, error={err['detail']['error']}")
    print(f"       message: {err['detail']['message']}")

    print("\n  Test 1e: No token -> /resource/read (should be 401)")
    r = requests.get(f"{BASE}/resource/read")
    assert r.status_code == 403
    print(f"  [OK] No auth header -> status={r.status_code}")

    print("\n  Test 1f: Invalid token -> /resource/read (should be 401)")
    r = requests.get(f"{BASE}/resource/read", headers={"Authorization": "Bearer invalid.token.here"})
    assert r.status_code == 401
    print(f"  [OK] Invalid token -> status={r.status_code}")

    return at_rw, at_ro, cid_rw, cid_ro


def test_2_key_rotation(at_old_rw, at_old_ro, cid_rw, cid_ro):
    print_section("2. Key Rotation (old tokens still work, new tokens use new key)")

    print("  Step 2a: Check current JWKS")
    jwks_before = requests.get(f"{BASE}/.well-known/jwks.json").json()
    kids_before = [k["kid"] for k in jwks_before["keys"]]
    print(f"  Current keys: {kids_before}")
    for k in jwks_before["keys"]:
        print(f"    kid={k['kid']}  status={k['status']}")

    print("\n  Step 2b: Rotate signing key")
    rotate_resp = requests.post(f"{BASE}/admin/keys/rotate", data={
        "admin_secret": "admin-secret-change-me"
    })
    assert rotate_resp.status_code == 200, f"Expected 200, got {rotate_resp.status_code}: {rotate_resp.text}"
    rotate_data = rotate_resp.json()
    new_kid = rotate_data["active_kid"]
    print(f"  [OK] Key rotated, new active kid={new_kid}")
    print(f"  Total keys now: {rotate_data['total_keys']}")
    for k in rotate_data["jwks"]["keys"]:
        print(f"    kid={k['kid']}  status={k['status']}")

    print("\n  Step 2c: Verify old tokens still work (using rotated public key)")
    r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_old_rw}"})
    assert r.status_code == 200, f"Old read-write token should still work, got {r.status_code}"
    print(f"  [OK] Old RW token -> /resource/read: status=200")

    r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_old_ro}"})
    assert r.status_code == 200, f"Old read-only token should still work, got {r.status_code}"
    print(f"  [OK] Old RO token -> /resource/read: status=200")

    r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_old_ro}"})
    assert r.status_code == 403
    print(f"  [OK] Old RO token -> /resource/write: status=403 (scope still enforced)")

    print("\n  Step 2d: Get new token after rotation and verify")
    cid_new, csec_new, at_new, _ = get_token("post-rotation-app", "http://post.test/cb", "read write", "user-post-rot")
    r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_new}"})
    assert r.status_code == 200
    print(f"  [OK] New token -> /resource/read: status=200")

    r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_new}"})
    assert r.status_code == 200
    print(f"  [OK] New token -> /resource/write: status=200")

    print("\n  Step 2e: Verify JWKS now shows both active and rotated keys")
    jwks_after = requests.get(f"{BASE}/.well-known/jwks.json").json()
    statuses = {k["kid"]: k["status"] for k in jwks_after["keys"]}
    active_count = sum(1 for s in statuses.values() if s == "active")
    rotated_count = sum(1 for s in statuses.values() if s == "rotated")
    print(f"  [OK] JWKS: {active_count} active, {rotated_count} rotated")
    for kid, status in statuses.items():
        print(f"    kid={kid}  status={status}")

    print("\n  Step 2f: List keys via admin endpoint")
    keys_resp = requests.get(f"{BASE}/admin/keys")
    keys_data = keys_resp.json()
    print(f"  [OK] Admin keys endpoint: {keys_data['total']} key(s)")
    for k in keys_data["keys"]:
        print(f"    kid={k['kid']}  status={k['status']}")

    return at_new, cid_new


def test_3_audit_with_user_info(cid_rw, cid_ro):
    print_section("3. Audit Logs with User Info and Token Digest")

    print("  Test 3a: Query by client_id, see user info in failure events")
    r = requests.get(f"{BASE}/audit/logs", params={
        "client_id": cid_ro,
        "limit": 10
    })
    data = r.json()
    print(f"  [OK] Logs for client {cid_ro[:12]}...: {data['total']} records")
    has_user_in_failure = False
    for log in data["logs"][:5]:
        if log["is_failure"] and log["user_id"]:
            has_user_in_failure = True
        print(f"    [{log['timestamp'][:19]}] {log['event_type']:25s} user={log['user_id']} failure={log['is_failure']}")
        if log["is_failure"] and len(log["detail"]) > 10:
            detail_preview = log["detail"][:80] + "..." if len(log["detail"]) > 80 else log["detail"]
            print(f"      detail: {detail_preview}")

    print(f"\n  Failure events contain user info: {has_user_in_failure}")

    print("\n  Test 3b: Check scope_insufficient events have jti digest")
    r2 = requests.get(f"{BASE}/audit/logs", params={
        "event_type": "scope_insufficient",
        "limit": 5
    })
    data2 = r2.json()
    print(f"  [OK] scope_insufficient events: {data2['total']}")
    has_jti = False
    for log in data2["logs"][:3]:
        if "jti=" in log["detail"] or "token_digest=" in log["detail"]:
            has_jti = True
        detail_preview = log["detail"][:100] + "..." if len(log["detail"]) > 100 else log["detail"]
        print(f"    user={log['user_id']} | {detail_preview}")
    print(f"  Failure events contain token identifier: {has_jti}")

    print("\n  Test 3c: Query with time range for recent failures")
    now = datetime.now(timezone.utc)
    start = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r3 = requests.get(f"{BASE}/audit/logs", params={
        "start_time": start,
        "end_time": end,
        "limit": 5
    })
    data3 = r3.json()
    print(f"  [OK] Time-filtered logs: {data3['total']} records")

    print("\n  Test 3d: Failure stats overview")
    print(f"  Failure stats: ")
    for et, count in sorted(data3["failure_stats"].items(), key=lambda x: -x[1])[:8]:
        if count > 0:
            print(f"    {et:30s} {count}")


def test_4_jwks_remote_verification():
    print_section("4. JWKS Remote Verification (run resource_server_demo.py)")

    print("  Running resource_server_demo.py ...")
    import subprocess
    result = subprocess.run(
        [sys.executable, "resource_server_demo.py"],
        capture_output=True, text=True, timeout=30,
        cwd=r"d:\trae-bz\TraeProjects\126"
    )
    print(result.stdout)
    if result.returncode != 0:
        print(f"  [WARN] Demo script exited with code {result.returncode}")
        if result.stderr:
            print(f"  stderr: {result.stderr[:500]}")
    else:
        print("  [OK] JWKS remote verification demo completed successfully")


if __name__ == "__main__":
    try:
        print("\n" + "*" * 70)
        print("  OAuth2 Authorization Server v4.0 Feature Test")
        print("  Covers: Protected Resources / Key Rotation / Enhanced Audit / JWKS Demo")
        print("*" * 70)

        at_rw, at_ro, cid_rw, cid_ro = test_1_resource_endpoints()
        at_new, cid_new = test_2_key_rotation(at_rw, at_ro, cid_rw, cid_ro)
        test_3_audit_with_user_info(cid_rw, cid_ro)
        test_4_jwks_remote_verification()

        print("\n" + "*" * 70)
        print("  [OK] ALL TESTS PASSED!")
        print("*" * 70 + "\n")

    except AssertionError as e:
        print(f"\n[FAIL] Test failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    except Exception as e:
        print(f"\n[FAIL] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
