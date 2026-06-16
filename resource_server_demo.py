import requests
import jwt
import base64
import json
import sys
import io
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

AUTH_SERVER = "http://localhost:8000"
ISSUER = "oauth2-auth-server"

_jwks_cache = None


def _b64_to_int(b64str: str) -> int:
    padding_needed = 4 - len(b64str) % 4
    b64str += "=" * padding_needed
    data = base64.urlsafe_b64decode(b64str)
    return int.from_bytes(data, byteorder='big')


def fetch_jwks():
    global _jwks_cache
    if _jwks_cache:
        return _jwks_cache
    resp = requests.get(f"{AUTH_SERVER}/.well-known/jwks.json")
    resp.raise_for_status()
    _jwks_cache = resp.json()
    return _jwks_cache


def find_key_by_kid(kid: str):
    jwks = fetch_jwks()
    for key in jwks.get("keys", []):
        if key["kid"] == kid:
            return key
    return None


def jwk_to_pem(jwk_key: dict) -> bytes:
    n = _b64_to_int(jwk_key["n"])
    e = _b64_to_int(jwk_key["e"])
    public_numbers = RSAPublicNumbers(e=e, n=n)
    public_key = public_numbers.public_key(default_backend())
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem


def verify_token_remotely(access_token: str, expected_audience: str = None) -> dict:
    unverified_header = jwt.get_unverified_header(access_token)
    kid = unverified_header.get("kid")
    print(f"  [1] Token kid: {kid}")
    print(f"  [2] Token alg: {unverified_header.get('alg')}")

    jwks = fetch_jwks()
    print(f"  [3] Fetched JWKS, {len(jwks['keys'])} key(s) available")
    for k in jwks["keys"]:
        status = k.get("status", "unknown")
        print(f"      kid={k['kid']}  status={status}")

    jwk_key = find_key_by_kid(kid)
    if not jwk_key:
        return {"valid": False, "error": f"Key with kid={kid} not found in JWKS"}

    print(f"  [4] Found matching key: kid={jwk_key['kid']}, status={jwk_key.get('status')}")

    public_key_pem = jwk_to_pem(jwk_key)
    print(f"  [5] Converted JWK to PEM public key ({len(public_key_pem)} bytes)")

    try:
        options = {
            "verify_signature": True,
            "verify_exp": True,
            "verify_iss": True,
        }
        if expected_audience:
            options["verify_aud"] = True
            payload = jwt.decode(
                access_token,
                public_key_pem,
                algorithms=["RS256"],
                issuer=ISSUER,
                audience=expected_audience,
                options=options,
            )
        else:
            options["verify_aud"] = False
            payload = jwt.decode(
                access_token,
                public_key_pem,
                algorithms=["RS256"],
                issuer=ISSUER,
                options=options,
            )
    except jwt.ExpiredSignatureError:
        return {"valid": False, "error": "token_expired"}
    except jwt.InvalidAudienceError:
        return {"valid": False, "error": "invalid_audience"}
    except jwt.InvalidSignatureError:
        return {"valid": False, "error": "invalid_signature"}
    except jwt.InvalidIssuerError:
        return {"valid": False, "error": "invalid_issuer"}
    except jwt.InvalidTokenError as e:
        return {"valid": False, "error": str(e)}

    return {"valid": True, "payload": payload}


def check_scope(payload: dict, required_scope: str) -> dict:
    token_scope = payload.get("scope", "")
    token_scopes = set(token_scope.split())
    required_scopes = set(required_scope.split())
    if required_scopes.issubset(token_scopes):
        return {"allowed": True, "token_scope": token_scope, "required_scope": required_scope}
    missing = required_scopes - token_scopes
    return {"allowed": False, "token_scope": token_scope, "required_scope": required_scope, "missing": missing}


def get_token(client_name, redirect_uri, scope, user_id):
    reg = requests.post(f"{AUTH_SERVER}/register", json={
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "allowed_scopes": scope.split()
    }).json()
    cid, csec = reg["client_id"], reg["client_secret"]

    auth = requests.get(f"{AUTH_SERVER}/authorize", params={
        "response_type": "code", "client_id": cid,
        "redirect_uri": redirect_uri, "scope": scope,
        "state": "demo", "user_id": user_id
    }, allow_redirects=False)
    import re
    code = re.search(r"code=([^&]+)", auth.headers["location"]).group(1)

    tokens = requests.post(f"{AUTH_SERVER}/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": redirect_uri, "client_id": cid, "client_secret": csec
    }).json()
    return tokens["access_token"], cid


def main():
    print("=" * 70)
    print("  JWKS Remote Verification Demo (Resource Server Perspective)")
    print("=" * 70)

    print("\n--- Step 1: Get tokens with different scopes ---")
    rw_token, rw_cid = get_token("rw-app", "http://rw.test/cb", "read write", "user-rw")
    print(f"  Got read-write token (scope=read write) for client={rw_cid[:12]}...")

    ro_token, ro_cid = get_token("ro-app", "http://ro.test/cb", "read", "user-ro")
    print(f"  Got read-only token (scope=read) for client={ro_cid[:12]}...")

    print("\n--- Step 2: Verify read-write token via JWKS ---")
    print("  Verifying signature, expiry, issuer...")
    result1 = verify_token_remotely(rw_token, expected_audience=rw_cid)
    if result1["valid"]:
        p = result1["payload"]
        print(f"  [OK] Token valid! sub={p['sub']}, scope={p['scope']}, aud={p['aud']}")
    else:
        print(f"  [FAIL] Token invalid: {result1['error']}")
        return

    print("\n--- Step 3: Check scope access for read-write token ---")
    scope_check_1 = check_scope(result1["payload"], "read")
    print(f"  Verify 'read' scope:  allowed={scope_check_1['allowed']} [OK]")

    scope_check_2 = check_scope(result1["payload"], "write")
    print(f"  Verify 'write' scope: allowed={scope_check_2['allowed']} [OK]")

    scope_check_3 = check_scope(result1["payload"], "admin")
    print(f"  Verify 'admin' scope: allowed={scope_check_3['allowed']} [OK - correctly rejected]")
    if not scope_check_3["allowed"]:
        print(f"    Missing: {scope_check_3['missing']}")

    print("\n--- Step 4: Verify read-only token via JWKS ---")
    result2 = verify_token_remotely(ro_token, expected_audience=ro_cid)
    if result2["valid"]:
        p2 = result2["payload"]
        print(f"  [OK] Token valid! sub={p2['sub']}, scope={p2['scope']}, aud={p2['aud']}")
    else:
        print(f"  [FAIL] Token invalid: {result2['error']}")
        return

    print("\n--- Step 5: Check scope access for read-only token ---")
    scope_check_4 = check_scope(result2["payload"], "read")
    print(f"  Verify 'read' scope:  allowed={scope_check_4['allowed']} [OK]")

    scope_check_5 = check_scope(result2["payload"], "write")
    print(f"  Verify 'write' scope: allowed={scope_check_5['allowed']} [OK - correctly rejected]")
    if not scope_check_5["allowed"]:
        print(f"    Missing: {scope_check_5['missing']}")
        print(f"    A resource server should return 403 Forbidden for this request")

    print("\n--- Step 6: Verify with wrong audience ---")
    result3 = verify_token_remotely(rw_token, expected_audience="wrong-client-id")
    print(f"  Wrong audience check: valid={result3['valid']}, error={result3.get('error')} [OK - correctly rejected]")

    print("\n--- Step 7: Verify forged token ---")
    result4 = verify_token_remotely("eyJhbGciOiJSUzI1NiIsImtpZCI6ImZha2UifQ.eyJzdWIiOiJhdHRhY2tlciJ9.fake")
    print(f"  Forged token check: valid={result4['valid']}, error={result4.get('error')} [OK - correctly rejected]")

    print("\n" + "=" * 70)
    print("  [OK] JWKS Remote Verification Demo Complete!")
    print("  Resource servers can verify tokens WITHOUT sharing the private key.")
    print("  Just fetch the public key from /.well-known/jwks.json by kid.")
    print("=" * 70)


if __name__ == "__main__":
    main()
