import requests
import json
import re

BASE = "http://localhost:8000"

print("=" * 60)
print("1. Register Client")
print("=" * 60)
reg_resp = requests.post(f"{BASE}/register", json={
    "client_name": "test-app",
    "redirect_uris": ["http://localhost:3000/callback"],
    "allowed_scopes": ["read", "write"]
})
client = reg_resp.json()
print(json.dumps(client, indent=2))
client_id = client["client_id"]
client_secret = client["client_secret"]

print("\n" + "=" * 60)
print("2. Authorize (get auth code via redirect)")
print("=" * 60)
auth_resp = requests.get(f"{BASE}/authorize", params={
    "response_type": "code",
    "client_id": client_id,
    "redirect_uri": "http://localhost:3000/callback",
    "scope": "read write",
    "state": "xyz123",
    "user_id": "user-001"
}, allow_redirects=False)
print(f"Status: {auth_resp.status_code}")
print(f"Location: {auth_resp.headers.get('location', 'N/A')}")
location = auth_resp.headers.get("location", "")
code_match = re.search(r"code=([^&]+)", location)
auth_code = code_match.group(1) if code_match else None
print(f"Auth Code: {auth_code}")

print("\n" + "=" * 60)
print("3. Exchange auth code for tokens")
print("=" * 60)
token_resp = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code",
    "code": auth_code,
    "redirect_uri": "http://localhost:3000/callback",
    "client_id": client_id,
    "client_secret": client_secret
})
tokens = token_resp.json()
print(json.dumps(tokens, indent=2))
access_token = tokens.get("access_token")
refresh_token = tokens.get("refresh_token")

print("\n" + "=" * 60)
print("4. Introspect the access token")
print("=" * 60)
intro_resp = requests.post(f"{BASE}/introspect", data={
    "token": access_token,
    "client_id": client_id,
    "client_secret": client_secret
})
print(json.dumps(intro_resp.json(), indent=2))

print("\n" + "=" * 60)
print("5. Refresh token rotation (get new tokens)")
print("=" * 60)
refresh_resp = requests.post(f"{BASE}/token", data={
    "grant_type": "refresh_token",
    "refresh_token": refresh_token,
    "client_id": client_id,
    "client_secret": client_secret
})
new_tokens = refresh_resp.json()
print(json.dumps(new_tokens, indent=2))
old_refresh_token = refresh_token
new_refresh_token = new_tokens.get("refresh_token")
new_access_token = new_tokens.get("access_token")

print("\n" + "=" * 60)
print("6. Reuse OLD refresh token (should detect theft)")
print("=" * 60)
old_refresh_resp = requests.post(f"{BASE}/token", data={
    "grant_type": "refresh_token",
    "refresh_token": old_refresh_token,
    "client_id": client_id,
    "client_secret": client_secret
})
print(f"Status: {old_refresh_resp.status_code}")
print(json.dumps(old_refresh_resp.json(), indent=2))

print("\n" + "=" * 60)
print("7. Revoke the NEW access token")
print("=" * 60)
revoke_resp = requests.post(f"{BASE}/revoke", data={
    "token": new_access_token,
    "client_id": client_id,
    "client_secret": client_secret
})
print(f"Status: {revoke_resp.status_code}")
print(json.dumps(revoke_resp.json(), indent=2))

print("\n" + "=" * 60)
print("8. Introspect after revocation (should be inactive)")
print("=" * 60)
intro2_resp = requests.post(f"{BASE}/introspect", data={
    "token": new_access_token,
    "client_id": client_id,
    "client_secret": client_secret
})
print(json.dumps(intro2_resp.json(), indent=2))

print("\n" + "=" * 60)
print("9. Wrong redirect_uri (should fail)")
print("=" * 60)
auth_resp2 = requests.get(f"{BASE}/authorize", params={
    "response_type": "code",
    "client_id": client_id,
    "redirect_uri": "http://evil.com/steal",
    "scope": "read",
    "state": "abc",
    "user_id": "user-001"
}, allow_redirects=False)
print(f"Status: {auth_resp2.status_code}")
print(json.dumps(auth_resp2.json(), indent=2))

print("\n" + "=" * 60)
print("10. Disallowed scope (should fail)")
print("=" * 60)
auth_resp3 = requests.get(f"{BASE}/authorize", params={
    "response_type": "code",
    "client_id": client_id,
    "redirect_uri": "http://localhost:3000/callback",
    "scope": "read admin",
    "state": "abc",
    "user_id": "user-001"
}, allow_redirects=False)
print(f"Status: {auth_resp3.status_code}")
print(json.dumps(auth_resp3.json(), indent=2))

print("\n" + "=" * 60)
print("11. Auth code reuse detection (new flow)")
print("=" * 60)
auth_resp4 = requests.get(f"{BASE}/authorize", params={
    "response_type": "code",
    "client_id": client_id,
    "redirect_uri": "http://localhost:3000/callback",
    "scope": "read",
    "state": "reuse-test",
    "user_id": "user-002"
}, allow_redirects=False)
loc4 = auth_resp4.headers.get("location", "")
code4 = re.search(r"code=([^&]+)", loc4).group(1)
token_resp4a = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code",
    "code": code4,
    "redirect_uri": "http://localhost:3000/callback",
    "client_id": client_id,
    "client_secret": client_secret
})
print(f"First use: {token_resp4a.status_code}")
token_resp4b = requests.post(f"{BASE}/token", data={
    "grant_type": "authorization_code",
    "code": code4,
    "redirect_uri": "http://localhost:3000/callback",
    "client_id": client_id,
    "client_secret": client_secret
})
print(f"Second use (replay): {token_resp4b.status_code}")
print(json.dumps(token_resp4b.json(), indent=2))

print("\nAll tests completed!")
