import jwt
import uuid
from datetime import datetime, timedelta, timezone
from config import (
    ALGORITHM, ISSUER, ACCESS_TOKEN_EXPIRES,
    get_active_key, get_key_by_kid, get_jwks
)
from storage import storage


def create_access_token(user_id: str, client_id: str, scope: str,
                        expires_delta: timedelta | None = None) -> tuple[str, str, datetime]:
    now = datetime.now(timezone.utc)
    exp = now + (expires_delta or ACCESS_TOKEN_EXPIRES)
    jti = str(uuid.uuid4())
    active_key = get_active_key()
    kid = active_key["kid"]
    private_key_pem = active_key["private_pem"]
    payload = {
        "iss": ISSUER,
        "sub": user_id,
        "aud": client_id,
        "scope": scope,
        "jti": jti,
        "iat": now,
        "exp": exp,
    }
    headers = {"kid": kid}
    token = jwt.encode(payload, private_key_pem, algorithm=ALGORITHM, headers=headers)
    return token, jti, exp


def decode_and_validate_token(token: str, client_id: str | None = None) -> dict | str:
    try:
        unverified_header = jwt.get_unverified_header(token)
        kid = unverified_header.get("kid")
        if not kid:
            return "missing_kid"
        key_entry = get_key_by_kid(kid)
        if not key_entry:
            return "unknown_kid"
        public_key_pem = key_entry["public_pem"]

        options = {
            "verify_signature": True,
            "verify_exp": True,
            "verify_iss": True,
        }
        if client_id:
            options["verify_aud"] = True
            payload = jwt.decode(
                token,
                public_key_pem,
                algorithms=[ALGORITHM],
                issuer=ISSUER,
                audience=client_id,
                options=options,
            )
        else:
            options["verify_aud"] = False
            payload = jwt.decode(
                token,
                public_key_pem,
                algorithms=[ALGORITHM],
                issuer=ISSUER,
                options=options,
            )
    except jwt.ExpiredSignatureError:
        return "token_expired"
    except jwt.InvalidAudienceError:
        return "invalid_audience"
    except jwt.InvalidIssuerError:
        return "invalid_issuer"
    except jwt.InvalidSignatureError:
        return "invalid_signature"
    except jwt.InvalidTokenError as e:
        return f"invalid_token: {str(e)}"

    jti = payload.get("jti")
    if jti and storage.is_blacklisted(jti):
        return "token_revoked"

    return payload


def get_public_keys_jwks():
    return get_jwks()


def decode_header(token: str) -> dict:
    return jwt.get_unverified_header(token)
