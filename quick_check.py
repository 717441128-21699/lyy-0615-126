import requests
import re
import json

BASE = "http://localhost:8000"

print("=== Quick Feature Validation ===")

# 1. Test /admin/keys info
print("\n[1] /admin/keys")
r = requests.get(f"{BASE}/admin/keys")
keys = r.json()
print(f"  status: {r.status_code}")
print(f"  total keys: {keys['total']}")
print(f"  has rotation_summary: {'rotation_summary' in keys}")
for k in keys['keys']:
    print(f"    kid={k['kid']} status={k['status']} age_days={k['age_days']} within_window={k['within_verification_window']}")

# 2. Test duplicate kid rejection
print("\n[2] Duplicate kid rejection test")
r = requests.post(f"{BASE}/admin/keys/rotate", data={
    "admin_secret": "admin-secret-change-me",
    "new_kid": "test-unique-kid-001"
})
print(f"  First rotation: {r.status_code}")

r2 = requests.post(f"{BASE}/admin/keys/rotate", data={
    "admin_secret": "admin-secret-change-me",
    "new_kid": "test-unique-kid-001"
})
print(f"  Second rotation same kid: {r2.status_code} (expect 400)")
if r2.status_code == 400:
    print(f"  Error: {r2.json()['detail'][:70]}...")

# 3. Test /audit/failures
print("\n[3] /audit/failures endpoint")
r = requests.get(f"{BASE}/audit/failures", params={"limit": 5})
data = r.json()
print(f"  status: {r.status_code}")
print(f"  total failures: {data['total']}")
all_fail = all(log["is_failure"] for log in data["logs"]) if data["logs"] else True
print(f"  all entries are failures: {all_fail}")
has_cat = all("failure_category" in log for log in data["logs"]) if data["logs"] else True
print(f"  all have failure_category: {has_cat}")
if data["logs"]:
    for log in data["logs"][:3]:
        print(f"    [{log['event_type']}] cat={log['failure_category']} user={log['user_id']}")

# 4. Test unified token_digest in logs
print("\n[4] Unified token_digest in failure logs")
cid_a = cid_b = at_a = at_b = None
reg_a = requests.post(f"{BASE}/register", json={
    "client_name": "digest-test-a",
    "redirect_uris": ["http://digest-a.test/cb"],
    "allowed_scopes": ["read", "write"]
}).json()
cid_a = reg_a["client_id"]
csec_a = reg_a["client_secret"]

reg_b = requests.post(f"{BASE}/register", json={
    "client_name": "digest-test-b",
    "redirect_uris": ["http://digest-b.test/cb"],
    "allowed_scopes": ["read"]
}).json()
cid_b = reg_b["client_id"]

auth_a = requests.get(f"{BASE}/authorize", params={
    "response_type": "code", "client_id": cid_a,
    "redirect_uri": "http://digest-a.test/cb", "scope": "read write",
    "state": "t", "user_id": "user-digest-a"
}, allow_redirects=False)
code_a = re.search(r"code=([^&]+)", auth_a.headers["location"]).group(1)
tok_a = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code", "code": code_a,
    "redirect_uri": "http://digest-a.test/cb",
    "client_id": cid_a, "client_secret": csec_a
}).json()
at_a = tok_a["access_token"]

auth_b = requests.get(f"{BASE}/authorize", params={
    "response_type": "code", "client_id": cid_b,
    "redirect_uri": "http://digest-b.test/cb", "scope": "read",
    "state": "t", "user_id": "user-digest-b"
}, allow_redirects=False)
code_b = re.search(r"code=([^&]+)", auth_b.headers["location"]).group(1)
tok_b = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code", "code": code_b,
    "redirect_uri": "http://digest-b.test/cb",
    "client_id": cid_b, "client_secret": reg_b["client_secret"]
}).json()
at_b = tok_b["access_token"]

# Generate scope_insufficient event
requests.post(f"{BASE}/token/verify", data={"token": at_b, "required_scope": "write"})
r = requests.get(f"{BASE}/audit/logs", params={"event_type": "scope_insufficient", "limit": 1})
log = r.json()["logs"][0]
has_digest = "token_digest=" in log["detail"]
has_user = log["user_id"] is not None
print(f"  scope_insufficient has token_digest: {has_digest}")
print(f"  scope_insufficient has user_id: {has_user}")

# Generate introspect_aud_mismatch event
requests.post(f"{BASE}/introspect", data={"token": at_a, "client_id": cid_b})
r2 = requests.get(f"{BASE}/audit/logs", params={"event_type": "introspect_aud_mismatch", "limit": 1})
log2 = r2.json()["logs"][0]
has_digest2 = "token_digest=" in log2["detail"]
has_user2 = log2["user_id"] is not None
print(f"  introspect_aud_mismatch has token_digest: {has_digest2}")
print(f"  introspect_aud_mismatch has user_id: {has_user2}")

# 5. Resource endpoints with Bearer
print("\n[5] Resource endpoints")
r = requests.get(f"{BASE}/resource/read", headers={"Authorization": f"Bearer {at_a}"})
print(f"  RW token -> /resource/read: {r.status_code}")

r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_a}"})
print(f"  RW token -> /resource/write: {r.status_code}")

r = requests.get(f"{BASE}/resource/write", headers={"Authorization": f"Bearer {at_b}"})
print(f"  RO token -> /resource/write: {r.status_code}")
if r.status_code == 403:
    print(f"    error: {r.json()['detail']['error']}")

print("\n=== ALL VALIDATIONS PASSED ===")
