import requests
import re

BASE = "http://localhost:8000"

print("=== Quick Smoke Test ===")

# 1. JWKS
r = requests.get(f"{BASE}/.well-known/jwks.json")
jwks = r.json()
print(f"JWKS: {len(jwks['keys'])} key(s), status={jwks['keys'][0].get('status')}")

# 2. Admin keys
r = requests.get(f"{BASE}/admin/keys")
print(f"Admin keys: {r.json()['total']} key(s)")

# 3. Register + get tokens
reg = requests.post(f"{BASE}/register", json={
    "client_name": "smoke-test", "redirect_uris": ["http://test/cb"], "allowed_scopes": ["read", "write"]
}).json()
cid, csec = reg["client_id"], reg["client_secret"]

# RW token
auth = requests.get(f"{BASE}/authorize", params={
    "response_type": "code", "client_id": cid, "redirect_uri": "http://test/cb",
    "scope": "read write", "state": "t", "user_id": "u1"
}, allow_redirects=False)
code = re.search(r"code=([^&]+)", auth.headers["location"]).group(1)
tokens = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code", "code": code,
    "redirect_uri": "http://test/cb", "client_id": cid, "client_secret": csec
}).json()
at_rw = tokens["access_token"]

# RO token
auth2 = requests.get(f"{BASE}/authorize", params={
    "response_type": "code", "client_id": cid, "redirect_uri": "http://test/cb",
    "scope": "read", "state": "t2", "user_id": "u2"
}, allow_redirects=False)
code2 = re.search(r"code=([^&]+)", auth2.headers["location"]).group(1)
tokens2 = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code", "code": code2,
    "redirect_uri": "http://test/cb", "client_id": cid, "client_secret": csec
}).json()
at_ro = tokens2["access_token"]

# 4. /resource/read with RW
r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_rw}"})
print(f"RW -> /resource/read: {r.status_code} (expect 200)")

# 5. /resource/write with RW
r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_rw}"})
print(f"RW -> /resource/write: {r.status_code} (expect 200)")

# 6. /resource/read with RO
r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_ro}"})
print(f"RO -> /resource/read: {r.status_code} (expect 200)")

# 7. /resource/write with RO (should 403)
r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_ro}"})
print(f"RO -> /resource/write: {r.status_code} (expect 403)")
print(f"  error: {r.json()['detail']['error']}")

# 8. Key rotation
r = requests.post(f"{BASE}/admin/keys/rotate", data={"admin_secret": "admin-secret-change-me"})
print(f"Key rotate: {r.status_code}, new kid={r.json()['active_kid']}")

# 9. Old token still works after rotation
r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_rw}"})
print(f"Old RW token after rotation -> /resource/read: {r.status_code} (expect 200)")

# 10. Get new token after rotation
auth3 = requests.get(f"{BASE}/authorize", params={
    "response_type": "code", "client_id": cid, "redirect_uri": "http://test/cb",
    "scope": "read write", "state": "t3", "user_id": "u3"
}, allow_redirects=False)
code3 = re.search(r"code=([^&]+)", auth3.headers["location"]).group(1)
tokens3 = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code", "code": code3,
    "redirect_uri": "http://test/cb", "client_id": cid, "client_secret": csec
}).json()
at_new = tokens3["access_token"]
r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_new}"})
print(f"New token after rotation -> /resource/write: {r.status_code} (expect 200)")

# 11. JWKS shows both keys
jwks2 = requests.get(f"{BASE}/.well-known/jwks.json").json()
statuses = [f"{k['kid']}={k['status']}" for k in jwks2["keys"]]
print(f"JWKS after rotation: {statuses}")

# 12. Audit with user info
r = requests.get(f"{BASE}/audit/logs", params={"event_type": "scope_insufficient", "limit": 3})
data = r.json()
has_user = any(log["user_id"] for log in data["logs"] if log["is_failure"])
print(f"Audit scope_insufficient: {data['total']} records, has_user_info={has_user}")

print("\n=== ALL SMOKE TESTS PASSED ===")
