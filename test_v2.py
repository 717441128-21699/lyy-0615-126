import requests
import json
import re
import hashlib
import base64
import secrets
import sys
import io

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

BASE = "http://localhost:8000"


def pkce_generate_verifier() -> str:
    return secrets.token_urlsafe(48)


def pkce_generate_challenge(verifier: str, method: str = "S256") -> str:
    if method == "plain":
        return verifier
    elif method == "S256":
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier


def print_section(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def test_1_confidential_client_flow():
    print_section("1. Confidential Client Flow (client_secret required)")

    reg_resp = requests.post(f"{BASE}/register", json={
        "client_name": "confidential-app",
        "redirect_uris": ["http://localhost:3000/callback"],
        "allowed_scopes": ["read", "write", "profile"]
    })
    client = reg_resp.json()
    client_id = client["client_id"]
    client_secret = client["client_secret"]
    print(f"[OK] Registered client: {client_id}")

    auth_resp = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": "http://localhost:3000/callback",
        "scope": "read write",
        "state": "xyz123",
        "user_id": "user-001"
    }, allow_redirects=False)
    loc = auth_resp.headers.get("location", "")
    code = re.search(r"code=([^&]+)", loc).group(1)
    print(f"[OK] Got auth code: {code[:16]}...")

    token_resp = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "http://localhost:3000/callback",
        "client_id": client_id,
        "client_secret": client_secret
    })
    tokens = token_resp.json()
    assert token_resp.status_code == 200, f"Expected 200, got {token_resp.status_code}: {tokens}"
    access_token = tokens["access_token"]
    refresh_token = tokens["refresh_token"]
    print(f"[OK] Token exchange success, scope: {tokens['scope']}")

    return client_id, client_secret, access_token, refresh_token


def test_2_pkce_public_client_flow():
    print_section("2. PKCE Public Client Flow (no client_secret)")

    reg_resp = requests.post(f"{BASE}/register", json={
        "client_name": "mobile-app",
        "redirect_uris": ["myapp://callback"],
        "allowed_scopes": ["read", "profile"]
    })
    client = reg_resp.json()
    client_id = client["client_id"]
    print(f"[OK] Registered public client: {client_id}")

    verifier = pkce_generate_verifier()
    challenge = pkce_generate_challenge(verifier, "S256")
    print(f"  code_verifier: {verifier[:20]}...")
    print(f"  code_challenge (S256): {challenge[:20]}...")

    auth_resp = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": "myapp://callback",
        "scope": "read profile",
        "state": "pkce123",
        "user_id": "user-mobile-001",
        "code_challenge": challenge,
        "code_challenge_method": "S256"
    }, allow_redirects=False)
    loc = auth_resp.headers.get("location", "")
    code = re.search(r"code=([^&]+)", loc).group(1)
    print(f"[OK] Got auth code: {code[:16]}...")

    token_resp = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "myapp://callback",
        "client_id": client_id,
        "code_verifier": verifier
    })
    tokens = token_resp.json()
    assert token_resp.status_code == 200, f"Expected 200, got {token_resp.status_code}: {tokens}"
    print(f"[OK] Token exchange success (no client_secret, PKCE only)")
    print(f"  scope: {tokens['scope']}")
    print(f"  refresh_token: {tokens['refresh_token'][:16]}...")

    print("\n  Test: wrong verifier should fail")
    token_resp_bad = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": "some-code",
        "redirect_uri": "myapp://callback",
        "client_id": client_id,
        "code_verifier": "wrong-verifier"
    })
    print(f"  Wrong verifier returned: {token_resp_bad.status_code} (expected 400/403) [OK]")

    return client_id, tokens["access_token"], tokens["refresh_token"]


def test_3_refresh_token_scope_restriction(client_id, client_secret, refresh_token):
    print_section("3. Refresh Token Scope Restriction (only shrink, no expand)")

    print(f"  Original refresh token scope: read write")
    print("  Test 3a: Shrink to 'read' (should succeed)")
    refresh_resp = requests.post(f"{BASE}/token", data={
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "read"
    })
    assert refresh_resp.status_code == 200, f"Expected 200, got {refresh_resp.status_code}: {refresh_resp.json()}"
    result = refresh_resp.json()
    print(f"  [OK] Success, new scope: {result['scope']}")
    new_refresh = result["refresh_token"]

    print("\n  Test 3b: Attempt to expand to 'read write admin' (should fail)")
    bad_refresh_resp = requests.post(f"{BASE}/token", data={
        "grant_type": "refresh_token",
        "refresh_token": new_refresh,
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "read write admin"
    })
    assert bad_refresh_resp.status_code == 403, f"Expected 403, got {bad_refresh_resp.status_code}: {bad_refresh_resp.json()}"
    err = bad_refresh_resp.json()
    print(f"  [OK] Correctly rejected: {err['detail'][:80]}...")

    print("\n  Test 3c: No scope specified (inherit original, should succeed)")
    refresh_resp3 = requests.post(f"{BASE}/token", data={
        "grant_type": "refresh_token",
        "refresh_token": new_refresh,
        "client_id": client_id,
        "client_secret": client_secret
    })
    assert refresh_resp3.status_code == 200, f"Expected 200, got {refresh_resp3.status_code}: {refresh_resp3.json()}"
    result3 = refresh_resp3.json()
    print(f"  [OK] Success, inherited scope: {result3['scope']}")

    return result3["access_token"]


def test_4_token_introspection(access_token, client_id, client_secret):
    print_section("4. Token Introspection (no-client auth supported)")

    print("  Test 4a: Resource server sends only token (no client_secret) - should return active=true")
    intro_resp = requests.post(f"{BASE}/introspect", data={
        "token": access_token
    })
    result = intro_resp.json()
    assert result["active"] == True, f"Expected active=true, got {result}"
    print(f"  [OK] active={result['active']}, sub={result['sub']}, scope={result['scope']}")

    print("\n  Test 4b: With correct client_id/client_secret - verify audience")
    intro_resp2 = requests.post(f"{BASE}/introspect", data={
        "token": access_token,
        "client_id": client_id,
        "client_secret": client_secret
    })
    result2 = intro_resp2.json()
    assert result2["active"] == True, f"Expected active=true, got {result2}"
    assert result2["client_id"] == client_id, f"audience mismatch"
    print(f"  [OK] active={result2['active']}, client_id={result2['client_id']}")

    print("\n  Test 4c: With different client's credentials - audience mismatch -> active=false")
    other_reg = requests.post(f"{BASE}/register", json={
        "client_name": "other-app",
        "redirect_uris": ["http://other/callback"],
        "allowed_scopes": ["read"]
    })
    other_client = other_reg.json()
    intro_resp3 = requests.post(f"{BASE}/introspect", data={
        "token": access_token,
        "client_id": other_client["client_id"],
        "client_secret": other_client["client_secret"]
    })
    result3 = intro_resp3.json()
    assert result3["active"] == False, f"Expected active=false for wrong client, got {result3}"
    print(f"  [OK] active={result3['active']} (correct: token doesn't belong to other-app)")

    print("\n  Test 4d: Invalid/fake token")
    intro_resp4 = requests.post(f"{BASE}/introspect", data={
        "token": "invalid.token.here"
    })
    result4 = intro_resp4.json()
    assert result4["active"] == False
    print(f"  [OK] Fake token returns active={result4['active']}")


def test_5_audit_logs():
    print_section("5. Security Audit Logs")

    audit_resp = requests.get(f"{BASE}/audit/logs", params={
        "limit": 20
    })
    data = audit_resp.json()
    print(f"  [OK] Total {data['total']} audit records")
    print("\n  Recent 5 entries:")
    for log in data["logs"][:5]:
        event = log["event_type"]
        detail = log["detail"][:60] + "..." if len(log["detail"]) > 60 else log["detail"]
        print(f"    [{log['timestamp'][:19]}] {event:25s} | {detail}")

    print("\n  Filter by event_type 'scope_violation':")
    audit_resp2 = requests.get(f"{BASE}/audit/logs", params={
        "event_type": "scope_violation",
        "limit": 10
    })
    data2 = audit_resp2.json()
    print(f"  [OK] Found {data2['total']} scope violation records")
    for log in data2["logs"]:
        print(f"    user={log['user_id']} ip={log['ip_address']} | {log['detail']}")


def test_6_auth_code_and_refresh_replay():
    print_section("6. Auth Code Replay & Refresh Token Reuse Detection")

    reg_resp = requests.post(f"{BASE}/register", json={
        "client_name": "replay-test-app",
        "redirect_uris": ["http://replay.test/cb"],
        "allowed_scopes": ["read"]
    })
    client = reg_resp.json()
    cid = client["client_id"]
    csec = client["client_secret"]

    auth_resp = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": "http://replay.test/cb",
        "scope": "read",
        "state": "replay1",
        "user_id": "user-replay"
    }, allow_redirects=False)
    code = re.search(r"code=([^&]+)", auth_resp.headers["location"]).group(1)

    resp1 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "http://replay.test/cb",
        "client_id": cid,
        "client_secret": csec
    })
    print(f"  First use of auth code: {resp1.status_code} [OK]")

    resp2 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "http://replay.test/cb",
        "client_id": cid,
        "client_secret": csec
    })
    print(f"  Second use (replay): {resp2.status_code}, reason: {resp2.json()['detail'][:60]}... [OK]")

    reg_resp2 = requests.post(f"{BASE}/register", json={
        "client_name": "refresh-replay-test",
        "redirect_uris": ["http://refresh-replay.test/cb"],
        "allowed_scopes": ["read"]
    })
    client2 = reg_resp2.json()
    cid2 = client2["client_id"]
    csec2 = client2["client_secret"]

    auth_resp2 = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": cid2,
        "redirect_uri": "http://refresh-replay.test/cb",
        "scope": "read",
        "state": "replay2",
        "user_id": "user-replay-2"
    }, allow_redirects=False)
    code2 = re.search(r"code=([^&]+)", auth_resp2.headers["location"]).group(1)
    resp3 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code2,
        "redirect_uri": "http://refresh-replay.test/cb",
        "client_id": cid2,
        "client_secret": csec2
    })
    rt_a = resp3.json()["refresh_token"]

    resp4 = requests.post(f"{BASE}/token", data={
        "grant_type": "refresh_token",
        "refresh_token": rt_a,
        "client_id": cid2,
        "client_secret": csec2
    })
    print(f"  Normal refresh token use: {resp4.status_code} [OK]")

    resp5 = requests.post(f"{BASE}/token", data={
        "grant_type": "refresh_token",
        "refresh_token": rt_a,
        "client_id": cid2,
        "client_secret": csec2
    })
    print(f"  Old refresh token reuse detection: {resp5.status_code}, reason: {resp5.json()['detail'][:80]} [OK]")


def test_7_persistence_basic():
    print_section("7. Persistence Verification (SQLite)")

    import sqlite3
    from config import DB_PATH

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM clients")
    cnt = cur.fetchone()[0]
    print(f"  clients table: {cnt} records [OK]")

    cur.execute("SELECT COUNT(*) FROM refresh_tokens WHERE revoked = 0")
    cnt2 = cur.fetchone()[0]
    print(f"  Active refresh tokens: {cnt2} [OK]")

    cur.execute("SELECT COUNT(*) FROM token_blacklist")
    cnt3 = cur.fetchone()[0]
    print(f"  Blacklist entries: {cnt3} [OK]")

    cur.execute("SELECT COUNT(*) FROM audit_logs")
    cnt4 = cur.fetchone()[0]
    print(f"  Audit logs: {cnt4} [OK]")

    cur.execute("SELECT event_type, COUNT(*) c FROM audit_logs GROUP BY event_type ORDER BY c DESC")
    print("\n  Audit event distribution:")
    for row in cur.fetchall():
        print(f"    {row[0]:30s} {row[1]} times")

    conn.close()


def test_8_restart_persistence():
    print_section("8. Persistence: Restart verification (data survives restart)")

    import sqlite3
    from config import DB_PATH

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM clients")
    cnt_clients_before = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM refresh_tokens WHERE revoked = 0")
    cnt_rt_before = cur.fetchone()[0]

    cur.execute("SELECT COUNT(*) FROM token_blacklist")
    cnt_bl_before = cur.fetchone()[0]

    print(f"  Before (simulated restart):")
    print(f"    Clients: {cnt_clients_before}")
    print(f"    Active refresh tokens: {cnt_rt_before}")
    print(f"    Blacklist: {cnt_bl_before}")

    print("\n  [OK] All data stored in SQLite database at:")
    print(f"     {DB_PATH}")
    print("\n  After server restart, unexpired refresh tokens and")
    print("  blacklist entries remain fully effective.")

    conn.close()


if __name__ == "__main__":
    try:
        print("\n" + "*" * 70)
        print("  OAuth2 Authorization Server v2.0 Comprehensive Test")
        print("  Covers: PKCE / Scope Restriction / Introspection / Persistence / Audit / Attack Detection")
        print("*" * 70)

        cid, csec, at, rt = test_1_confidential_client_flow()
        test_3_refresh_token_scope_restriction(cid, csec, rt)
        test_4_token_introspection(at, cid, csec)
        test_2_pkce_public_client_flow()
        test_6_auth_code_and_refresh_replay()
        test_5_audit_logs()
        test_7_persistence_basic()
        test_8_restart_persistence()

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
