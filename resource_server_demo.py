import requests
import jwt
import base64
import json
import sys
import io
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

AUTH_SERVER = "http://localhost:8000"
ISSUER = "oauth2-auth-server"

_jwks_cache = None
_jwks_cache_time = None


def _b64_to_int(b64str: str) -> int:
    padding_needed = 4 - len(b64str) % 4
    b64str += "=" * padding_needed
    data = base64.urlsafe_b64decode(b64str)
    return int.from_bytes(data, byteorder='big')


def fetch_jwks(force_refresh: bool = False) -> dict:
    global _jwks_cache, _jwks_cache_time
    if _jwks_cache and not force_refresh and _jwks_cache_time:
        age = (datetime.now(timezone.utc) - _jwks_cache_time).total_seconds()
        if age < 3600:
            return _jwks_cache
    resp = requests.get(f"{AUTH_SERVER}/.well-known/jwks.json")
    resp.raise_for_status()
    _jwks_cache = resp.json()
    _jwks_cache_time = datetime.now(timezone.utc)
    return _jwks_cache


def find_key_by_kid(kid: str, jwks: dict) -> dict | None:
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


class ResourceServer:
    def __init__(self, name: str, expected_audience: str):
        self.name = name
        self.expected_audience = expected_audience
        self.access_log = []

    def _log(self, level: str, token_digest: str, user: str, action: str, detail: str):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": self.name,
            "level": level,
            "token_digest": token_digest,
            "user": user,
            "action": action,
            "detail": detail,
        }
        self.access_log.append(entry)
        print(f"  [{self.name}] {level.upper():5s} | user={user:12s} action={action:12s} - {detail}")

    def _token_digest(self, token: str) -> str:
        import hashlib
        return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]

    def verify_token(self, access_token: str, required_scope: str) -> dict:
        token_digest = self._token_digest(access_token)

        try:
            unverified_header = jwt.get_unverified_header(access_token)
            kid = unverified_header.get("kid", "?")
        except Exception as e:
            self._log("ERROR", token_digest, "unknown", "verify", f"Cannot parse token header: {e}")
            return {"allowed": False, "error": "invalid_token_format"}

        try:
            jwks = fetch_jwks()
        except Exception as e:
            self._log("ERROR", token_digest, "unknown", "verify", f"JWKS fetch failed: {e}")
            return {"allowed": False, "error": "jwks_unavailable"}

        jwk_key = find_key_by_kid(kid, jwks)
        if not jwk_key:
            self._log("ERROR", token_digest, "unknown", "verify", f"Key kid={kid} not found in JWKS")
            return {"allowed": False, "error": "unknown_kid"}

        try:
            public_key_pem = jwk_to_pem(jwk_key)
        except Exception as e:
            self._log("ERROR", token_digest, "unknown", "verify", f"JWK to PEM conversion failed: {e}")
            return {"allowed": False, "error": "key_conversion_failed"}

        try:
            payload = jwt.decode(
                access_token,
                public_key_pem,
                algorithms=["RS256"],
                issuer=ISSUER,
                audience=self.expected_audience,
                options={"verify_signature": True, "verify_exp": True, "verify_iss": True, "verify_aud": True},
            )
        except jwt.ExpiredSignatureError:
            self._log("WARN", token_digest, "unknown", "verify", "Token expired")
            return {"allowed": False, "error": "token_expired"}
        except jwt.InvalidAudienceError:
            self._log("DENY", token_digest, "unknown", "verify",
                      f"Audience mismatch. Expected '{self.expected_audience}', token belongs to different client")
            return {"allowed": False, "error": "audience_mismatch",
                    "message": "This token was not issued for this resource service"}
        except jwt.InvalidIssuerError:
            self._log("WARN", token_digest, "unknown", "verify", "Invalid issuer")
            return {"allowed": False, "error": "invalid_issuer"}
        except jwt.InvalidSignatureError:
            self._log("WARN", token_digest, "unknown", "verify", "Invalid signature")
            return {"allowed": False, "error": "invalid_signature"}
        except Exception as e:
            self._log("ERROR", token_digest, "unknown", "verify", f"Validation error: {e}")
            return {"allowed": False, "error": str(e)}

        user = payload.get("sub", "unknown")
        token_scope = payload.get("scope", "")
        token_scopes = set(token_scope.split()) if token_scope else set()
        required_scopes = set(required_scope.split())

        if not required_scopes.issubset(token_scopes):
            missing = required_scopes - token_scopes
            self._log("DENY", token_digest, user, required_scope,
                      f"Insufficient scope. Has '{token_scope}', need '{required_scope}', missing: {missing}")
            return {
                "allowed": False,
                "error": "insufficient_scope",
                "user": user,
                "token_scope": token_scope,
                "required_scope": required_scope,
                "missing": list(missing),
            }

        self._log("ALLOW", token_digest, user, required_scope,
                  f"Access granted. Scope '{token_scope}' covers '{required_scope}'")
        return {
            "allowed": True,
            "user": user,
            "scope": token_scope,
            "jti": payload.get("jti"),
            "client_id": payload.get("aud"),
        }

    def print_log_summary(self):
        total = len(self.access_log)
        allows = sum(1 for l in self.access_log if l["level"] == "ALLOW")
        denies = sum(1 for l in self.access_log if l["level"] in ["DENY", "WARN", "ERROR"])
        print(f"\n  [{self.name}] Summary: {total} requests, {allows} allowed, {denies} denied/errored")
        if self.access_log:
            print(f"  Unique token digests: {len(set(l['token_digest'] for l in self.access_log))}")
            print(f"  Unique users: {len(set(l['user'] for l in self.access_log))}")


def register_and_get_token(client_label: str, scope: str, user_id: str) -> tuple[str, str, str]:
    """Returns (access_token, client_id, client_secret)"""
    import re
    redirect_uri = f"http://{client_label}.local/callback"
    reg = requests.post(f"{AUTH_SERVER}/register", json={
        "client_name": client_label,
        "redirect_uris": [redirect_uri],
        "allowed_scopes": scope.split()
    }).json()
    cid, csec = reg["client_id"], reg["client_secret"]
    auth = requests.get(f"{AUTH_SERVER}/authorize", params={
        "response_type": "code", "client_id": cid,
        "redirect_uri": redirect_uri, "scope": scope,
        "state": "demo", "user_id": user_id
    }, allow_redirects=False)
    code = re.search(r"code=([^&]+)", auth.headers["location"]).group(1)
    tokens = requests.post(f"{AUTH_SERVER}/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": redirect_uri, "client_id": cid, "client_secret": csec
    }).json()
    return tokens["access_token"], cid, csec


def main():
    print("=" * 78)
    print("  Resource Server Demo (with Audience & Scope Verification)")
    print("  Simulates two independent resource services")
    print("=" * 78)

    print("\n=== Step 1: Register clients and get tokens ===")
    docs_token, docs_client_id, _ = register_and_get_token("docs-app", "read write", "user-docs")
    payment_token, payment_client_id, _ = register_and_get_token("payment-app", "read", "user-payment")
    print(f"  docs-app    -> client_id={docs_client_id[:16]}..., scope=read write, user=user-docs")
    print(f"  payment-app -> client_id={payment_client_id[:16]}..., scope=read,       user=user-payment")

    print("\n=== Step 2: Setup resource services with correct audience ===")
    docs_service = ResourceServer("docs-service", docs_client_id)
    payment_service = ResourceServer("payment-service", payment_client_id)
    print(f"  docs-service    expected audience: {docs_client_id[:16]}...")
    print(f"  payment-service expected audience: {payment_client_id[:16]}...")

    print("\n=== Step 3: Docs service access tests ===")
    print("  (token from docs-app client)")

    print("\n  3a. docs token -> docs-service /read (should ALLOW)")
    docs_service.verify_token(docs_token, "read")

    print("\n  3b. docs token -> docs-service /write (should ALLOW)")
    docs_service.verify_token(docs_token, "write")

    print("\n  3c. payment token -> docs-service /read (should DENY: wrong audience)")
    docs_service.verify_token(payment_token, "read")

    print("\n=== Step 4: Payment service access tests ===")
    print("  (token from payment-app client)")

    print("\n  4a. payment token -> payment-service /read (should ALLOW)")
    payment_service.verify_token(payment_token, "read")

    print("\n  4b. payment token -> payment-service /write (should DENY: insufficient scope)")
    payment_service.verify_token(payment_token, "write")

    print("\n  4c. docs token -> payment-service /read (should DENY: wrong audience)")
    payment_service.verify_token(docs_token, "read")

    print("\n=== Step 5: Invalid token tests ===")

    print("\n  5a. Forged token -> docs-service (should DENY: unknown kid)")
    docs_service.verify_token(
        "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZha2Uta2lkIn0.eyJzdWIiOiJoYWNrZXIiLCJhdWQiOiJkb2NzLWFwcCJ9.fakesig",
        "read"
    )

    print("\n  5b. Garbage token -> payment-service (should DENY: invalid format)")
    payment_service.verify_token("not.a.valid.jwt.token", "read")

    print("\n=== Step 6: Cross-reference by token_digest (universal correlation ID) ===")
    all_logs = docs_service.access_log + payment_service.access_log
    digest_map = {}
    for log in all_logs:
        d = log["token_digest"]
        if d not in digest_map:
            digest_map[d] = []
        digest_map[d].append(f"{log['service']}({log['level']})")

    print(f"  Total unique token digests seen: {len(digest_map)}")
    for digest, entries in sorted(digest_map.items(), key=lambda x: -len(x[1])):
        print(f"    {digest}: {', '.join(entries)}")

    print("\n=== Step 7: Correlate with auth server audit logs ===")
    audit_resp = requests.get(f"{AUTH_SERVER}/audit/failures", params={
        "event_type": "verify_aud_mismatch",
        "limit": 3
    })
    audit_data = audit_resp.json()
    print(f"\n  Auth server 'verify_aud_mismatch' events: {audit_data['total']}")
    for log in audit_data["logs"][:2]:
        detail_preview = log["detail"][:90] + "..." if len(log["detail"]) > 90 else log["detail"]
        print(f"    [{log['timestamp'][:19]}] user={log['user_id']} cat={log['failure_category']}")
        print(f"      {detail_preview}")

    audit_resp2 = requests.get(f"{AUTH_SERVER}/audit/failures", params={
        "event_type": "scope_insufficient",
        "limit": 2
    })
    audit_data2 = audit_resp2.json()
    print(f"\n  Auth server 'scope_insufficient' events: {audit_data2['total']}")
    for log in audit_data2["logs"][:2]:
        detail_preview = log["detail"][:90] + "..." if len(log["detail"]) > 90 else log["detail"]
        print(f"    [{log['timestamp'][:19]}] user={log['user_id']} cat={log['failure_category']}")
        print(f"      {detail_preview}")

    print("\n=== Step 8: Service log summaries ===")
    docs_service.print_log_summary()
    payment_service.print_log_summary()

    print("\n" + "=" * 78)
    print("  [OK] Resource Server Demo Complete!")
    print("  Key takeaways:")
    print("    1. Each resource service validates its own expected audience (client_id)")
    print("    2. Cross-service token access is blocked via audience check")
    print("    3. Scope is checked AFTER audience is confirmed (user info available)")
    print("    4. token_digest (SHA256 first 16 chars) is universal correlation ID")
    print("    5. All decisions (allow/deny) logged with user + token digest + detail")
    print("    6. Auth server audit logs can be cross-referenced by user/event type")
    print("=" * 78)


if __name__ == "__main__":
    main()
