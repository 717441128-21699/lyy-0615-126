import requests
import json
import re
import hashlib
import base64
import secrets
import sys
import io
from datetime import datetime, timedelta, timezone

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


def test_setup():
    print_section("Test Setup - Register Client and Get Tokens")

    reg_resp = requests.post(f"{BASE}/register", json={
        "client_name": "test-client-v3",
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
        "state": "v3-test-001",
        "user_id": "user-v3-001"
    }, allow_redirects=False)
    loc = auth_resp.headers.get("location", "")
    code = re.search(r"code=([^&]+)", loc).group(1)
    print(f"[OK] Got auth code")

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
    print(f"[OK] Got access token with scope: {tokens['scope']}")

    auth_resp2 = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": "http://localhost:3000/callback",
        "scope": "read",
        "state": "v3-test-002",
        "user_id": "user-v3-002"
    }, allow_redirects=False)
    loc2 = auth_resp2.headers.get("location", "")
    code2 = re.search(r"code=([^&]+)", loc2).group(1)

    token_resp2 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code2,
        "redirect_uri": "http://localhost:3000/callback",
        "client_id": client_id,
        "client_secret": client_secret
    })
    tokens2 = token_resp2.json()
    access_token_read_only = tokens2["access_token"]
    print(f"[OK] Got read-only access token with scope: {tokens2['scope']}")

    return client_id, client_secret, access_token, refresh_token, access_token_read_only


def test_1_token_verify_with_scope(client_id, client_secret, access_token, access_token_read_only):
    print_section("1. Token Verify with Required Scope (Resource Server API)")

    print("  Test 1a: Token has 'read write', verify 'read' -> should be allowed")
    verify_resp = requests.post(f"{BASE}/token/verify", data={
        "token": access_token,
        "required_scope": "read"
    })
    result = verify_resp.json()
    assert result["allowed"] == True, f"Expected allowed=true, got {result}"
    assert result["active"] == True
    print(f"  [OK] allowed={result['allowed']}, reason='{result['reason']}'")
    print(f"       token_scope='{result['token_scope']}', required='{result['required_scope']}'")

    print("\n  Test 1b: Token has 'read write', verify 'write' -> should be allowed")
    verify_resp2 = requests.post(f"{BASE}/token/verify", data={
        "token": access_token,
        "required_scope": "write"
    })
    result2 = verify_resp2.json()
    assert result2["allowed"] == True, f"Expected allowed=true, got {result2}"
    print(f"  [OK] allowed={result2['allowed']}, reason='{result2['reason']}'")

    print("\n  Test 1c: Token has 'read write', verify 'read write' -> should be allowed")
    verify_resp3 = requests.post(f"{BASE}/token/verify", data={
        "token": access_token,
        "required_scope": "read write"
    })
    result3 = verify_resp3.json()
    assert result3["allowed"] == True
    print(f"  [OK] allowed={result3['allowed']}, reason='{result3['reason']}'")

    print("\n  Test 1d: Read-only token verify 'write' -> should be REJECTED")
    verify_resp4 = requests.post(f"{BASE}/token/verify", data={
        "token": access_token_read_only,
        "required_scope": "write"
    })
    result4 = verify_resp4.json()
    assert result4["allowed"] == False, f"Expected allowed=false, got {result4}"
    assert result4["active"] == True
    assert result4["error"] == "scope_insufficient"
    print(f"  [OK] allowed={result4['allowed']} (correctly rejected)")
    print(f"       reason='{result4['reason']}'")
    print(f"       token_scope='{result4['token_scope']}', required='{result4['required_scope']}'")

    print("\n  Test 1e: Read-only token verify 'admin' -> should be REJECTED")
    verify_resp5 = requests.post(f"{BASE}/token/verify", data={
        "token": access_token_read_only,
        "required_scope": "admin"
    })
    result5 = verify_resp5.json()
    assert result5["allowed"] == False
    assert result5["error"] == "scope_insufficient"
    print(f"  [OK] allowed={result5['allowed']}, reason='{result5['reason']}'")

    print("\n  Test 1f: Invalid token -> should return inactive")
    verify_resp6 = requests.post(f"{BASE}/token/verify", data={
        "token": "invalid.token.here",
        "required_scope": "read"
    })
    result6 = verify_resp6.json()
    assert result6["allowed"] == False
    assert result6["active"] == False
    print(f"  [OK] invalid token -> allowed={result6['allowed']}, reason='{result6['reason']}'")

    print("\n  Test 1g: With client credentials -> should also verify audience")
    verify_resp7 = requests.post(f"{BASE}/token/verify", data={
        "token": access_token,
        "required_scope": "read",
        "client_id": client_id,
        "client_secret": client_secret
    })
    result7 = verify_resp7.json()
    assert result7["allowed"] == True
    print(f"  [OK] With client auth -> allowed={result7['allowed']}, client_id={result7['client_id']}")


def test_2_introspect_clientid_only(client_id, client_secret, access_token):
    print_section("2. Introspection Enhancement - client_id only check")

    other_reg = requests.post(f"{BASE}/register", json={
        "client_name": "other-client-v3",
        "redirect_uris": ["http://other/callback"],
        "allowed_scopes": ["read"]
    })
    other_client = other_reg.json()
    other_client_id = other_client["client_id"]
    other_client_secret = other_client["client_secret"]
    print(f"[OK] Registered other client: {other_client_id}")

    print("  Test 2a: Introspect without client_id -> active=true (no audience check)")
    intro_resp = requests.post(f"{BASE}/introspect", data={
        "token": access_token
    })
    result = intro_resp.json()
    assert result["active"] == True
    print(f"  [OK] active={result['active']}, client_id={result['client_id']}")

    print("\n  Test 2b: Introspect with CORRECT client_id only (no secret) -> active=true")
    intro_resp2 = requests.post(f"{BASE}/introspect", data={
        "token": access_token,
        "client_id": client_id
    })
    result2 = intro_resp2.json()
    assert result2["active"] == True, f"Expected active=true, got {result2}"
    print(f"  [OK] active={result2['active']} (correct: token belongs to this client)")

    print("\n  Test 2c: Introspect with WRONG client_id only (no secret) -> active=false")
    intro_resp3 = requests.post(f"{BASE}/introspect", data={
        "token": access_token,
        "client_id": other_client_id
    })
    result3 = intro_resp3.json()
    assert result3["active"] == False, f"Expected active=false for wrong client_id, got {result3}"
    print(f"  [OK] active={result3['active']} (correct: token does NOT belong to other-client)")

    print("\n  Test 2d: Introspect with wrong client_id AND wrong secret -> 401 invalid_client")
    intro_resp4 = requests.post(f"{BASE}/introspect", data={
        "token": access_token,
        "client_id": other_client_id,
        "client_secret": "wrong-secret"
    })
    assert intro_resp4.status_code == 401, f"Expected 401, got {intro_resp4.status_code}"
    print(f"  [OK] Status {intro_resp4.status_code} (correct: invalid client credentials)")

    print("\n  Test 2e: Introspect with correct client_id+secret -> active=true")
    intro_resp5 = requests.post(f"{BASE}/introspect", data={
        "token": access_token,
        "client_id": client_id,
        "client_secret": client_secret
    })
    result5 = intro_resp5.json()
    assert result5["active"] == True
    print(f"  [OK] active={result5['active']} (correct: client credentials + audience match)")


def test_3_jwks_and_key_rotation():
    print_section("3. JWKS Endpoint and Key Rotation Foundation")

    print("  Test 3a: Get JWKS from /.well-known/jwks.json")
    jwks_resp = requests.get(f"{BASE}/.well-known/jwks.json")
    jwks = jwks_resp.json()
    assert "keys" in jwks
    assert len(jwks["keys"]) > 0
    key = jwks["keys"][0]
    assert key["kty"] == "RSA"
    assert key["use"] == "sig"
    assert key["alg"] == "RS256"
    assert "kid" in key
    assert "n" in key
    assert "e" in key
    print(f"  [OK] JWKS returned {len(jwks['keys'])} key(s)")
    print(f"       kid={key['kid']}, alg={key['alg']}, kty={key['kty']}")
    print(f"       n (first 30 chars): {key['n'][:30]}...")

    print("\n  Test 3b: Verify discovery document has jwks_uri")
    disc_resp = requests.get(f"{BASE}/.well-known/openid-configuration")
    disc = disc_resp.json()
    assert "jwks_uri" in disc
    assert "token_verification_endpoint" in disc
    assert "RS256" in disc.get("id_token_signing_alg_values_supported", [])
    print(f"  [OK] jwks_uri = {disc['jwks_uri']}")
    print(f"  [OK] token_verification_endpoint = {disc['token_verification_endpoint']}")
    print(f"  [OK] id_token_signing_alg_values_supported = {disc['id_token_signing_alg_values_supported']}")

    print("\n  Test 3c: Verify JWT token has kid header matching JWKS")
    import jwt
    reg_resp = requests.post(f"{BASE}/register", json={
        "client_name": "jwks-test-client",
        "redirect_uris": ["http://jwks.test/cb"],
        "allowed_scopes": ["read"]
    })
    client = reg_resp.json()
    auth_resp = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": client["client_id"],
        "redirect_uri": "http://jwks.test/cb",
        "scope": "read",
        "state": "jwks-test",
        "user_id": "user-jwks"
    }, allow_redirects=False)
    code = re.search(r"code=([^&]+)", auth_resp.headers["location"]).group(1)
    token_resp = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "http://jwks.test/cb",
        "client_id": client["client_id"],
        "client_secret": client["client_secret"]
    })
    token = token_resp.json()["access_token"]
    header = jwt.get_unverified_header(token)
    assert "kid" in header, "Token missing kid header"
    token_kid = header["kid"]
    jwks_kids = [k["kid"] for k in jwks["keys"]]
    assert token_kid in jwks_kids, f"Token kid '{token_kid}' not found in JWKS {jwks_kids}"
    print(f"  [OK] Token kid='{token_kid}' matches JWKS")
    print(f"  [OK] JWT algorithm in header: {header.get('alg')}")


def test_4_audit_log_enhanced(client_id):
    print_section("4. Enhanced Audit Log Query")

    print("  Test 4a: Get audit logs with event_type filter")
    audit_resp = requests.get(f"{BASE}/audit/logs", params={
        "event_type": "scope_insufficient",
        "limit": 10
    })
    data = audit_resp.json()
    assert "total" in data
    assert "failure_stats" in data
    assert "is_failure" in data["logs"][0] if data["logs"] else True
    print(f"  [OK] Total 'scope_insufficient' records: {data['total']}")
    print(f"  [OK] failure_stats present: {list(data['failure_stats'].keys())[:5]}...")

    print("\n  Test 4b: Filter by client_id")
    audit_resp2 = requests.get(f"{BASE}/audit/logs", params={
        "client_id": client_id,
        "limit": 5
    })
    data2 = audit_resp2.json()
    if data2["logs"]:
        for log in data2["logs"][:3]:
            print(f"    [{log['timestamp'][:19]}] {log['event_type']:25s} failure={log['is_failure']} | {log['detail'][:60]}")
    print(f"  [OK] Filtered by client_id: {data2['total']} records")

    print("\n  Test 4c: Time range filter")
    now = datetime.now(timezone.utc)
    one_hour_ago = (now - timedelta(hours=1)).isoformat()
    one_hour_future = (now + timedelta(hours=1)).isoformat()
    audit_resp3 = requests.get(f"{BASE}/audit/logs", params={
        "start_time": one_hour_ago,
        "end_time": one_hour_future,
        "limit": 5
    })
    data3 = audit_resp3.json()
    print(f"  [OK] Time range filter: {data3['total']} records in last hour")

    print("\n  Test 4d: Pagination with offset")
    audit_resp4 = requests.get(f"{BASE}/audit/logs", params={
        "limit": 2,
        "offset": 0
    })
    data4 = audit_resp4.json()
    print(f"  [OK] Page 0: {len(data4['logs'])} records, total={data4['total']}")

    audit_resp5 = requests.get(f"{BASE}/audit/logs", params={
        "limit": 2,
        "offset": 2
    })
    data5 = audit_resp5.json()
    print(f"  [OK] Page 2: {len(data5['logs'])} records, total={data5['total']}")

    print("\n  Test 4e: Combined filters + failure stats")
    audit_resp6 = requests.get(f"{BASE}/audit/logs", params={
        "client_id": client_id,
        "event_type": "scope_granted",
        "limit": 5
    })
    data6 = audit_resp6.json()
    print(f"  [OK] Combined filter: {data6['total']} records")
    print(f"  [OK] Summary: {data6['summary']}")

    print("\n  Test 4f: Failure events overview")
    audit_resp7 = requests.get(f"{BASE}/audit/logs", params={
        "limit": 1
    })
    data7 = audit_resp7.json()
    print("  Failure event counts:")
    for et, count in sorted(data7["failure_stats"].items(), key=lambda x: -x[1])[:5]:
        if count > 0:
            print(f"    {et:30s} {count} times")


def test_5_read_only_scope_access_refused():
    print_section("5. Integrated Test: Read-Only Token Cannot Access Write Endpoint")

    print("  Setup: Create two clients, one with read-write, one with read-only")

    reg_rw = requests.post(f"{BASE}/register", json={
        "client_name": "resource-rw-app",
        "redirect_uris": ["http://rw.test/cb"],
        "allowed_scopes": ["read", "write"]
    })
    client_rw = reg_rw.json()
    cid_rw = client_rw["client_id"]
    csec_rw = client_rw["client_secret"]

    reg_ro = requests.post(f"{BASE}/register", json={
        "client_name": "resource-ro-app",
        "redirect_uris": ["http://ro.test/cb"],
        "allowed_scopes": ["read"]
    })
    client_ro = reg_ro.json()
    cid_ro = client_ro["client_id"]
    csec_ro = client_ro["client_secret"]

    print("  Step 1: Get read-write token (scope=read write)")
    auth_resp = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": cid_rw,
        "redirect_uri": "http://rw.test/cb",
        "scope": "read write",
        "state": "rw-test",
        "user_id": "user-rw"
    }, allow_redirects=False)
    code_rw = re.search(r"code=([^&]+)", auth_resp.headers["location"]).group(1)
    token_resp = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code_rw,
        "redirect_uri": "http://rw.test/cb",
        "client_id": cid_rw,
        "client_secret": csec_rw
    })
    token_rw = token_resp.json()["access_token"]
    scope_rw = token_resp.json()["scope"]
    print(f"  [OK] RW token scope: {scope_rw}")

    print("\n  Step 2: Get read-only token (scope=read)")
    auth_resp2 = requests.get(f"{BASE}/authorize", params={
        "response_type": "code",
        "client_id": cid_ro,
        "redirect_uri": "http://ro.test/cb",
        "scope": "read",
        "state": "ro-test",
        "user_id": "user-ro"
    }, allow_redirects=False)
    code_ro = re.search(r"code=([^&]+)", auth_resp2.headers["location"]).group(1)
    token_resp2 = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code",
        "code": code_ro,
        "redirect_uri": "http://ro.test/cb",
        "client_id": cid_ro,
        "client_secret": csec_ro
    })
    token_ro = token_resp2.json()["access_token"]
    scope_ro = token_resp2.json()["scope"]
    print(f"  [OK] RO token scope: {scope_ro}")

    print("\n  Step 3: Verify RW token accessing /resource/write (need 'write' scope)")
    verify_rw = requests.post(f"{BASE}/token/verify", data={
        "token": token_rw,
        "required_scope": "write"
    })
    result_rw = verify_rw.json()
    print(f"  RW token verify 'write': allowed={result_rw['allowed']}")
    assert result_rw["allowed"] == True, "RW token should be allowed to write"

    print("\n  Step 4: Verify RO token accessing /resource/write (need 'write' scope)")
    verify_ro = requests.post(f"{BASE}/token/verify", data={
        "token": token_ro,
        "required_scope": "write"
    })
    result_ro = verify_ro.json()
    print(f"  RO token verify 'write': allowed={result_ro['allowed']}")
    print(f"  Reason: {result_ro['reason']}")
    assert result_ro["allowed"] == False, "RO token should NOT be allowed to write"
    assert result_ro["error"] == "scope_insufficient"

    print("\n  Step 5: Both tokens accessing /resource/read (need 'read' scope)")
    verify_rw_read = requests.post(f"{BASE}/token/verify", data={
        "token": token_rw,
        "required_scope": "read"
    })
    verify_ro_read = requests.post(f"{BASE}/token/verify", data={
        "token": token_ro,
        "required_scope": "read"
    })
    print(f"  RW token verify 'read': allowed={verify_rw_read.json()['allowed']}")
    print(f"  RO token verify 'read': allowed={verify_ro_read.json()['allowed']}")
    assert verify_rw_read.json()["allowed"] == True
    assert verify_ro_read.json()["allowed"] == True

    print("\n  [OK] All scope access control tests passed!")


if __name__ == "__main__":
    try:
        print("\n" + "*" * 70)
        print("  OAuth2 Authorization Server v3.0 Feature Test")
        print("  Covers: Scope Verify API / Introspect Enhancement / JWKS / Enhanced Audit")
        print("*" * 70)

        client_id, client_secret, access_token, refresh_token, access_token_read_only = test_setup()
        test_1_token_verify_with_scope(client_id, client_secret, access_token, access_token_read_only)
        test_2_introspect_clientid_only(client_id, client_secret, access_token)
        test_3_jwks_and_key_rotation()
        test_4_audit_log_enhanced(client_id)
        test_5_read_only_scope_access_refused()

        print("\n" + "*" * 70)
        print("  [OK] ALL NEW FEATURE TESTS PASSED!")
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
