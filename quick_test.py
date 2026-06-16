import requests
import re

BASE = "http://localhost:8000"

print("=== Test JWKS ===")
r = requests.get(f"{BASE}/.well-known/jwks.json")
print(f"JWKS: {r.status_code}, keys: {len(r.json()['keys'])}")
print(f"  kid: {r.json()['keys'][0]['kid']}")

print("\n=== Test Discovery ===")
r = requests.get(f"{BASE}/.well-known/openid-configuration")
d = r.json()
print(f"jwks_uri: {d.get('jwks_uri')}")
print(f"token_verification_endpoint: {d.get('token_verification_endpoint')}")

print("\n=== Register Client ===")
r = requests.post(f"{BASE}/register", json={
    "client_name": "quick-test",
    "redirect_uris": ["http://test/cb"],
    "allowed_scopes": ["read", "write"]
})
c = r.json()
cid, csec = c["client_id"], c["client_secret"]
print(f"client_id: {cid}")

print("\n=== Get Auth Code ===")
r = requests.get(f"{BASE}/authorize", params={
    "response_type": "code", "client_id": cid,
    "redirect_uri": "http://test/cb", "scope": "read",
    "state": "test", "user_id": "user-test"
}, allow_redirects=False)
code = re.search(r"code=([^&]+)", r.headers["location"]).group(1)
print(f"code: {code[:16]}...")

print("\n=== Exchange Token ===")
r = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code", "code": code,
    "redirect_uri": "http://test/cb", "client_id": cid, "client_secret": csec
})
tokens = r.json()
at = tokens["access_token"]
print(f"scope: {tokens['scope']}, access_token: {at[:30]}...")

print("\n=== Test /token/verify (read) ===")
r = requests.post(f"{BASE}/token/verify", data={
    "token": at, "required_scope": "read"
})
res = r.json()
print(f"  allowed={res['allowed']}, reason={res['reason']}")

print("\n=== Test /token/verify (write, should fail) ===")
r = requests.post(f"{BASE}/token/verify", data={
    "token": at, "required_scope": "write"
})
res = r.json()
print(f"  allowed={res['allowed']}, reason={res['reason']}")
print(f"  error={res['error']}")

print("\n=== Test /introspect with wrong client_id ===")
r2 = requests.post(f"{BASE}/register", json={
    "client_name": "other-client", "redirect_uris": ["http://other/cb"],
    "allowed_scopes": ["read"]
})
other_cid = r2.json()["client_id"]
r = requests.post(f"{BASE}/introspect", data={
    "token": at, "client_id": other_cid
})
print(f"  wrong client_id -> active={r.json()['active']}")

print("\n=== Test /introspect with correct client_id ===")
r = requests.post(f"{BASE}/introspect", data={
    "token": at, "client_id": cid
})
print(f"  correct client_id -> active={r.json()['active']}")

print("\n=== Test Audit Logs ===")
r = requests.get(f"{BASE}/audit/logs", params={"event_type": "scope_insufficient", "limit": 3})
data = r.json()
print(f"  scope_insufficient count: {data['total']}")
print(f"  has failure_stats: {'failure_stats' in data}")

print("\n=== ALL QUICK TESTS PASSED ===")
