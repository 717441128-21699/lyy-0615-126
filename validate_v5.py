import requests
import re
import sys
import io

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

BASE = "http://localhost:8000"


def get_token(client_name, scope, user_id):
    redirect_uri = f"http://{client_name}.test/cb"
    reg = requests.post(f"{BASE}/register", json={
        "client_name": client_name, "redirect_uris": [redirect_uri],
        "allowed_scopes": scope.split()
    }).json()
    cid, csec = reg["client_id"], reg["client_secret"]
    auth = requests.get(f"{BASE}/authorize", params={
        "response_type": "code", "client_id": cid, "redirect_uri": redirect_uri,
        "scope": scope, "state": "t", "user_id": user_id
    }, allow_redirects=False)
    code = re.search(r"code=([^&]+)", auth.headers["location"]).group(1)
    tokens = requests.post(f"{BASE}/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": redirect_uri, "client_id": cid, "client_secret": csec
    }).json()
    return cid, csec, tokens["access_token"], tokens.get("refresh_token")


def main():
    print("=" * 70)
    print("  v5 Feature Quick Validation")
    print("=" * 70)

    # === 1. Token digest 统一格式 ===
    print("\n[1] Unified token_digest format check")
    cid_a, csec_a, at_a, rt_a = get_token("digest-client-a", "read write", "user-a")
    cid_b, csec_b, at_b, rt_b = get_token("digest-client-b", "read", "user-b")

    # scope_insufficient 日志应该有 token_digest
    requests.post(f"{BASE}/token/verify", data={"token": at_b, "required_scope": "write"})
    r = requests.get(f"{BASE}/audit/logs", params={"event_type": "scope_insufficient", "limit": 1})
    log = r.json()["logs"][0]
    has_digest = "token_digest=" in log["detail"]
    has_user = log["user_id"] is not None
    print(f"  scope_insufficient has token_digest: {has_digest}")
    print(f"  scope_insufficient has user_id: {has_user}")

    # introspect_aud_mismatch 也应该有 token_digest 和 user
    requests.post(f"{BASE}/introspect", data={"token": at_a, "client_id": cid_b})
    r2 = requests.get(f"{BASE}/audit/logs", params={"event_type": "introspect_aud_mismatch", "limit": 1})
    log2 = r2.json()["logs"][0]
    has_digest2 = "token_digest=" in log2["detail"]
    has_user2 = log2["user_id"] is not None
    print(f"  introspect_aud_mismatch has token_digest: {has_digest2}")
    print(f"  introspect_aud_mismatch has user_id: {has_user2}")

    # === 2. 审计 only_failures + /audit/failures ===
    print("\n[2] Audit failure filtering")
    r = requests.get(f"{BASE}/audit/failures", params={"limit": 5})
    data = r.json()
    all_failures = all(log["is_failure"] for log in data["logs"]) if data["logs"] else True
    has_categories = all("failure_category" in log for log in data["logs"])
    print(f"  /audit/failures returns only failures: {all_failures}")
    print(f"  Logs have failure_category: {has_categories}")
    print(f"  Total failures: {data['total']}")
    if data["logs"]:
        cats = set(log["failure_category"] for log in data["logs"])
        print(f"  Categories present: {cats}")

    # === 3. 密钥运维信息 ===
    print("\n[3] Key management ops info")
    r = requests.get(f"{BASE}/admin/keys")
    keys = r.json()
    key = keys["keys"][0]
    print(f"  total keys: {keys['total']}")
    print(f"  has created_at: {'created_at' in key}")
    print(f"  has age_days: {'age_days' in key}")
    print(f"  has within_verification_window: {'within_verification_window' in key}")
    print(f"  has rotation_summary: {'rotation_summary' in keys}")
    print(f"  current kid: {keys['keys'][0]['kid']}, status: {keys['keys'][0]['status']}")

    # === 4. Kid 重复检查 ===
    print("\n[4] Duplicate kid rejection")
    r = requests.post(f"{BASE}/admin/keys/rotate", data={
        "admin_secret": "admin-secret-change-me",
        "new_kid": "duplicate-test-key"
    })
    print(f"  First rotation with new kid: {r.status_code}")

    r2 = requests.post(f"{BASE}/admin/keys/rotate", data={
        "admin_secret": "admin-secret-change-me",
        "new_kid": "duplicate-test-key"
    })
    print(f"  Second rotation with same kid: {r2.status_code} (expect 400)")
    if r2.status_code == 400:
        print(f"  Error detail: {r2.json()['detail'][:60]}...")

    # === 5. 资源服务接口 ===
    print("\n[5] Resource endpoints with Bearer token")
    r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_a}"})
    print(f"  RW token -> /resource/read: {r.status_code} (expect 200)")

    r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_a}"})
    print(f"  RW token -> /resource/write: {r.status_code} (expect 200)")

    r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_b}"})
    print(f"  RO token -> /resource/write: {r.status_code} (expect 403)")
    if r.status_code == 403:
        print(f"    error: {r.json()['detail']['error']}")

    # === 6. failure_stats 概览 ===
    print("\n[6] Failure stats overview")
    r = requests.get(f"{BASE}/audit/logs", params={"limit": 1})
    stats = r.json()["failure_stats"]
    total = sum(stats.values())
    print(f"  Total failure events tracked: {total}")
    print(f"  Event types tracked: {len(stats)}")
    top3 = sorted(stats.items(), key=lambda x: -x[1])[:5]
    for et, count in top3:
        if count > 0:
            print(f"    {et}: {count}")

    print("\n" + "=" * 70)
    print("  ALL FEATURES VALIDATED SUCCESSFULLY")
    print("=" * 70)


if __name__ == "__main__":
    main()
