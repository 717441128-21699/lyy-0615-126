import secrets
import hashlib
import base64
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Query, Form, Request
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional

from config import AUTH_CODE_EXPIRES, AUTH_CODE_LENGTH, REFRESH_TOKEN_EXPIRES
from models import ClientRegistrationRequest, AuditLogEntry
from storage import storage, _to_aware
from jwt_utils import create_access_token, decode_and_validate_token

app = FastAPI(title="OAuth2 Authorization Server", version="2.0.0")


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: Optional[str] = None
    scope: str


class IntrospectResponse(BaseModel):
    active: bool
    sub: Optional[str] = None
    client_id: Optional[str] = None
    scope: Optional[str] = None
    exp: Optional[int] = None
    iat: Optional[int] = None
    iss: Optional[str] = None
    jti: Optional[str] = None


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _parse_scope(requested_scope: str, allowed_scopes: list[str]) -> list[str]:
    scopes = requested_scope.split()
    denied = [s for s in scopes if s not in allowed_scopes]
    if denied:
        raise HTTPException(status_code=400, detail=f"requested scopes not allowed: {denied}")
    return scopes


def _validate_scope_subset(new_scope: str, original_scope: str) -> bool:
    new_set = set(new_scope.split())
    original_set = set(original_scope.split())
    return new_set.issubset(original_set)


def _pkce_generate_challenge(verifier: str, method: str = "S256") -> str:
    if method == "plain":
        return verifier
    elif method == "S256":
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier


@app.post("/register")
def register_client(req: ClientRegistrationRequest, request: Request):
    client = storage.register_client(
        client_name=req.client_name,
        redirect_uris=req.redirect_uris,
        allowed_scopes=req.allowed_scopes,
    )
    storage.log_audit(
        event_type="client_registered",
        client_id=client.client_id,
        ip_address=_get_client_ip(request),
        detail=f"Client '{req.client_name}' registered with scopes: {req.allowed_scopes}",
    )
    return {
        "client_id": client.client_id,
        "client_secret": client.client_secret,
        "client_name": client.client_name,
        "redirect_uris": client.redirect_uris,
        "allowed_scopes": client.allowed_scopes,
    }


@app.get("/authorize")
def authorize_get(
    request: Request,
    response_type: str = Query(...),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query(...),
    state: str = Query(...),
    user_id: str = Query("user-001"),
    code_challenge: Optional[str] = Query(None),
    code_challenge_method: Optional[str] = Query("S256"),
):
    if response_type != "code":
        storage.log_audit(
            event_type="auth_failed",
            client_id=client_id,
            user_id=user_id,
            ip_address=_get_client_ip(request),
            detail=f"Unsupported response_type: {response_type}",
        )
        return JSONResponse(status_code=400, content={"error": "unsupported_response_type"})

    client = storage.get_client(client_id)
    if not client:
        storage.log_audit(
            event_type="auth_failed",
            client_id=client_id,
            user_id=user_id,
            ip_address=_get_client_ip(request),
            detail="Unknown client_id",
        )
        return JSONResponse(status_code=400, content={"error": "invalid_client"})

    if redirect_uri not in client.redirect_uris:
        storage.log_audit(
            event_type="auth_failed",
            client_id=client_id,
            user_id=user_id,
            ip_address=_get_client_ip(request),
            detail=f"Invalid redirect_uri: {redirect_uri}",
        )
        return JSONResponse(status_code=400, content={"error": "invalid_redirect_uri"})

    _parse_scope(scope, client.allowed_scopes)

    if code_challenge and code_challenge_method not in ["plain", "S256"]:
        storage.log_audit(
            event_type="auth_failed",
            client_id=client_id,
            user_id=user_id,
            ip_address=_get_client_ip(request),
            detail=f"Unsupported code_challenge_method: {code_challenge_method}",
        )
        return JSONResponse(status_code=400, content={"error": "invalid_request", "error_description": "unsupported code_challenge_method"})

    code = secrets.token_urlsafe(AUTH_CODE_LENGTH)
    storage.store_auth_code(
        code=code,
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=scope,
        user_id=user_id,
        ttl=AUTH_CODE_EXPIRES,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )

    storage.log_audit(
        event_type="auth_code_issued",
        client_id=client_id,
        user_id=user_id,
        ip_address=_get_client_ip(request),
        detail=f"Auth code issued for scope: {scope}" + (" with PKCE" if code_challenge else ""),
    )

    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(url=f"{redirect_uri}{sep}code={code}&state={state}", status_code=302)


@app.post("/token")
def token_endpoint(
    request: Request,
    grant_type: str = Form(...),
    code: Optional[str] = Form(None),
    redirect_uri: Optional[str] = Form(None),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    scope: Optional[str] = Form(None),
    code_verifier: Optional[str] = Form(None),
):
    client_ip = _get_client_ip(request)
    if grant_type == "authorization_code":
        return _handle_authorization_code_grant(code, redirect_uri, client_id, client_secret, code_verifier, client_ip)
    elif grant_type == "refresh_token":
        return _handle_refresh_token_grant(refresh_token, client_id, client_secret, scope, client_ip)
    else:
        storage.log_audit(
            event_type="token_failed",
            client_id=client_id,
            ip_address=client_ip,
            detail=f"Unsupported grant_type: {grant_type}",
        )
        raise HTTPException(status_code=400, detail="unsupported_grant_type")


def _handle_authorization_code_grant(code, redirect_uri, client_id, client_secret, code_verifier, client_ip):
    if not code or not redirect_uri or not client_id:
        raise HTTPException(status_code=400, detail="missing_required_parameter")

    client = storage.get_client(client_id)
    if not client:
        raise HTTPException(status_code=401, detail="invalid_client")

    auth_record_pre = storage.get_auth_code(code)
    if not auth_record_pre:
        storage.log_audit(
            event_type="token_failed",
            client_id=client_id,
            ip_address=client_ip,
            detail="Auth code not found",
        )
        raise HTTPException(status_code=400, detail="invalid_grant - code not found")

    is_public_client = auth_record_pre.code_challenge is not None

    if not is_public_client:
        if not client_secret:
            storage.log_audit(
                event_type="token_failed",
                client_id=client_id,
                ip_address=client_ip,
                detail="client_secret required for confidential (non-PKCE) client",
            )
            raise HTTPException(status_code=401, detail="invalid_client")
        if not storage.validate_client(client_id, client_secret):
            storage.log_audit(
                event_type="token_failed",
                client_id=client_id,
                ip_address=client_ip,
                detail="client_secret validation failed",
            )
            raise HTTPException(status_code=401, detail="invalid_client")

    result = storage.consume_auth_code(code, client_id, redirect_uri, code_verifier)
    if isinstance(result, str):
        error_map = {
            "invalid_code": ("invalid_grant - code not found", 400),
            "code_already_used": ("invalid_grant - possible attack detected, token family revoked", 403),
            "code_expired": ("invalid_grant - authorization code expired", 400),
            "client_mismatch": ("invalid_grant - client_id mismatch", 403),
            "redirect_uri_mismatch": ("invalid_grant - redirect_uri mismatch", 403),
            "missing_code_verifier": ("invalid_grant - PKCE code_verifier required", 400),
            "invalid_code_verifier": ("invalid_grant - PKCE code_verifier mismatch", 403),
        }
        error_detail, status = error_map.get(result, ("invalid_grant", 400))
        storage.log_audit(
            event_type="token_failed",
            client_id=client_id,
            ip_address=client_ip,
            detail=f"Auth code exchange failed: {result}",
        )
        raise HTTPException(status_code=status, detail=error_detail)

    auth_record = result

    access_token, jti, exp = create_access_token(
        user_id=auth_record.user_id,
        client_id=client_id,
        scope=auth_record.scope,
    )

    refresh_tok = secrets.token_urlsafe(48)
    storage.store_refresh_token(
        token=refresh_tok,
        client_id=client_id,
        user_id=auth_record.user_id,
        scope=auth_record.scope,
        ttl=REFRESH_TOKEN_EXPIRES,
    )

    storage.log_audit(
        event_type="token_issued",
        client_id=client_id,
        user_id=auth_record.user_id,
        ip_address=client_ip,
        detail=f"Tokens issued via auth_code, scope: {auth_record.scope}" +
               (" (PKCE public client)" if auth_record.code_challenge else " (confidential client)"),
    )

    return TokenResponse(
        access_token=access_token,
        expires_in=int((exp - datetime.now(timezone.utc)).total_seconds()),
        refresh_token=refresh_tok,
        scope=auth_record.scope,
    )


def _handle_refresh_token_grant(refresh_token_str, client_id, client_secret, requested_scope, client_ip):
    if not refresh_token_str or not client_id:
        raise HTTPException(status_code=400, detail="missing_required_parameter")

    client = storage.get_client(client_id)
    if not client:
        raise HTTPException(status_code=401, detail="invalid_client")

    if not storage.validate_client(client_id, client_secret or ""):
        storage.log_audit(
            event_type="token_failed",
            client_id=client_id,
            ip_address=client_ip,
            detail="client_secret validation failed on refresh",
        )
        raise HTTPException(status_code=401, detail="invalid_client")

    old_record = storage.get_refresh_token(refresh_token_str)
    if not old_record:
        storage.log_audit(
            event_type="token_failed",
            client_id=client_id,
            ip_address=client_ip,
            detail="Refresh failed: unknown refresh token",
        )
        raise HTTPException(status_code=400, detail="invalid_grant - unknown refresh token")

    if old_record.revoked:
        storage.log_audit(
            event_type="refresh_token_reuse",
            client_id=old_record.client_id,
            user_id=old_record.user_id,
            ip_address=client_ip,
            detail=f"Refresh token {refresh_token_str[:8]}... was reused. Entire token family revoked.",
        )
        session = storage._get_session()
        try:
            now = datetime.now(timezone.utc)
            storage._revoke_family(session, old_record.user_id, old_record.client_id)
            session.commit()
        finally:
            session.close()
        raise HTTPException(status_code=403, detail="refresh token reuse detected - entire token family revoked")

    if old_record.client_id != client_id:
        storage.log_audit(
            event_type="token_failed",
            client_id=client_id,
            ip_address=client_ip,
            detail="Refresh failed: client_id mismatch",
        )
        raise HTTPException(status_code=403, detail="invalid_grant - client_id mismatch")

    if _to_aware(old_record.expires_at) < datetime.now(timezone.utc):
        storage.log_audit(
            event_type="token_failed",
            client_id=client_id,
            ip_address=client_ip,
            detail="Refresh failed: token expired",
        )
        raise HTTPException(status_code=400, detail="invalid_grant - refresh token expired")

    new_scope = requested_scope if requested_scope else old_record.scope
    if requested_scope:
        if not _validate_scope_subset(new_scope, old_record.scope):
            storage.log_audit(
                event_type="scope_violation",
                client_id=client_id,
                user_id=old_record.user_id,
                ip_address=client_ip,
                detail=f"Attempted to expand scope from '{old_record.scope}' to '{new_scope}'",
            )
            raise HTTPException(
                status_code=403,
                detail=f"scope escalation not allowed: original scope '{old_record.scope}', requested '{new_scope}'"
            )
        _parse_scope(new_scope, client.allowed_scopes)

    result = storage.use_refresh_token(refresh_token_str, client_id)
    if isinstance(result, str):
        if result == "refresh_token_reused":
            raise HTTPException(status_code=403, detail="refresh token reuse detected - entire token family revoked")
        error_map = {
            "invalid_refresh_token": ("invalid_grant - unknown refresh token", 400),
            "client_mismatch": ("invalid_grant - client_id mismatch", 403),
            "refresh_token_expired": ("invalid_grant - refresh token expired", 400),
        }
        error_detail, status = error_map.get(result, ("invalid_grant", 400))
        raise HTTPException(status_code=status, detail=error_detail)

    access_token, jti, exp = create_access_token(
        user_id=old_record.user_id,
        client_id=client_id,
        scope=new_scope,
    )

    new_refresh = secrets.token_urlsafe(48)
    storage.store_refresh_token(
        token=new_refresh,
        client_id=client_id,
        user_id=old_record.user_id,
        scope=new_scope,
        ttl=REFRESH_TOKEN_EXPIRES,
        previous_token=refresh_token_str,
    )

    storage.log_audit(
        event_type="token_rotated",
        client_id=client_id,
        user_id=old_record.user_id,
        ip_address=client_ip,
        detail=f"Tokens rotated, scope: {new_scope}",
    )

    return TokenResponse(
        access_token=access_token,
        expires_in=int((exp - datetime.now(timezone.utc)).total_seconds()),
        refresh_token=new_refresh,
        scope=new_scope,
    )


@app.post("/introspect")
def introspect_token(
    request: Request,
    token: str = Form(...),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
):
    client_ip = _get_client_ip(request)

    if client_id and client_secret:
        if not storage.validate_client(client_id, client_secret):
            storage.log_audit(
                event_type="introspect_failed",
                client_id=client_id,
                ip_address=client_ip,
                detail="client authentication failed for introspection",
            )
            raise HTTPException(status_code=401, detail="invalid_client")

    validate_audience = client_id if client_id and client_secret else None
    result = decode_and_validate_token(token, client_id=validate_audience)

    if isinstance(result, str):
        storage.log_audit(
            event_type="introspect_inactive",
            client_id=client_id,
            ip_address=client_ip,
            detail=f"Token introspection returned inactive: {result}",
        )
        return IntrospectResponse(active=False)

    token_client = result.get("aud")
    if validate_audience and token_client != validate_audience:
        storage.log_audit(
            event_type="introspect_aud_mismatch",
            client_id=client_id,
            ip_address=client_ip,
            detail=f"Token audience '{token_client}' does not match requesting client '{validate_audience}'",
        )
        return IntrospectResponse(active=False)

    return IntrospectResponse(
        active=True,
        sub=result.get("sub"),
        client_id=token_client,
        scope=result.get("scope"),
        exp=result.get("exp"),
        iat=result.get("iat"),
        iss=result.get("iss"),
        jti=result.get("jti"),
    )


@app.post("/revoke")
def revoke_token(
    request: Request,
    token: str = Form(...),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    reason: Optional[str] = Form("user_revocation"),
):
    client_ip = _get_client_ip(request)

    if client_id and client_secret:
        if not storage.validate_client(client_id, client_secret):
            raise HTTPException(status_code=401, detail="invalid_client")

    validate_audience = client_id if client_id and client_secret else None
    result = decode_and_validate_token(token, client_id=validate_audience)

    if isinstance(result, str):
        return JSONResponse(status_code=200, content={"status": "ok"})

    jti = result.get("jti")
    sub = result.get("sub")
    aud = result.get("aud")
    exp = datetime.fromtimestamp(result["exp"], tz=timezone.utc)
    if jti:
        storage.add_to_blacklist(jti=jti, expires_at=exp, reason=reason)
        storage.log_audit(
            event_type="token_revoked",
            client_id=aud,
            user_id=sub,
            ip_address=client_ip,
            detail=f"Token (jti={jti[:12]}...) revoked: {reason}",
        )

    return JSONResponse(status_code=200, content={"status": "revoked"})


@app.get("/audit/logs")
def get_audit_logs(
    request: Request,
    event_type: Optional[str] = Query(None),
    client_id: Optional[str] = Query(None),
    user_id: Optional[str] = Query(None),
    limit: int = Query(100, le=500),
):
    client_ip = _get_client_ip(request)
    logs = storage.get_audit_logs(
        event_type=event_type,
        client_id=client_id,
        user_id=user_id,
        limit=limit,
    )
    return {
        "total": len(logs),
        "logs": [
            {
                "id": log.id,
                "event_type": log.event_type,
                "timestamp": log.timestamp.isoformat(),
                "client_id": log.client_id,
                "user_id": log.user_id,
                "ip_address": log.ip_address,
                "detail": log.detail,
            }
            for log in logs
        ],
    }


@app.get("/.well-known/openid-configuration")
def discovery():
    base = "http://localhost:8000"
    return {
        "issuer": "oauth2-auth-server",
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "introspection_endpoint": f"{base}/introspect",
        "revocation_endpoint": f"{base}/revoke",
        "registration_endpoint": f"{base}/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["plain", "S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
        "scopes_supported": ["read", "write", "admin"],
    }


@app.on_event("startup")
async def startup_cleanup():
    import asyncio

    async def periodic_cleanup():
        while True:
            await asyncio.sleep(300)
            storage.cleanup_expired()

    asyncio.create_task(periodic_cleanup())
