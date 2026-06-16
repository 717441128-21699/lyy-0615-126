import jwt
import uuid
from datetime import datetime, timedelta, timezone
from config import SECRET_KEY, ALGORITHM, ISSUER, ACCESS_TOKEN_EXPIRES
from storage import storage


def create_access_token(user_id: str, client_id: str, scope: str,
                        expires_delta: timedelta | None = None) -> tuple[str, str, datetime]:
    now = datetime.now(timezone.utc)
    exp = now + (expires_delta or ACCESS_TOKEN_EXPIRES)
    jti = str(uuid.uuid4())
    payload = {
        "iss": ISSUER,
        "sub": user_id,
        "aud": client_id,
        "scope": scope,
        "jti": jti,
        "iat": now,
        "exp": exp,
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token, jti, exp


def decode_and_validate_token(token: str, client_id: str | None = None) -> dict | str:
    try:
        options = {
            "verify_signature": True,
            "verify_exp": True,
            "verify_iss": True,
        }
        if client_id:
            options["verify_aud"] = True
            payload = jwt.decode(
                token,
                SECRET_KEY,
                algorithms=[ALGORITHM],
                issuer=ISSUER,
                audience=client_id,
                options=options,
            )
        else:
            options["verify_aud"] = False
            payload = jwt.decode(
                token,
                SECRET_KEY,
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
    except jwt.InvalidTokenError:
        return "invalid_token"

    jti = payload.get("jti")
    if jti and storage.is_blacklisted(jti):
        return "token_revoked"

    return payload
