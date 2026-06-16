import os
import secrets
import hashlib
import base64
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Query, Form, Request, Depends
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional

from config import (
    AUTH_CODE_EXPIRES, AUTH_CODE_LENGTH, REFRESH_TOKEN_EXPIRES,
    rotate_keys, get_jwks, get_active_key, get_rotation_info, get_key_info, is_key_within_verification_window
)
from models import ClientRegistrationRequest, AuditLogEntry
from storage import storage, _to_aware
from jwt_utils import create_access_token, decode_and_validate_token, get_public_keys_jwks, decode_header

app = FastAPI(title="OAuth2 Authorization Server", version="2.0.0")

bearer_scheme = HTTPBearer()


def _extract_token_info(token: str) -> dict:
    try:
        unverified = decode_header(token)
        kid = unverified.get("kid", "?")
    except Exception:
        kid = "?"
    return {"kid": kid}


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _short_digest(s: str) -> str:
    if not s:
        return "?"
    return s[:8] + "..."


def _require_bearer(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)):
    token = credentials.credentials
    result = decode_and_validate_token(token)
    if isinstance(result, str):
        raise HTTPException(status_code=401, detail=f"invalid_token: {result}", headers={"WWW-Authenticate": "Bearer"})
    return result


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


class TokenVerifyResponse(BaseModel):
    allowed: bool
    active: bool
    token_scope: Optional[str] = None
    required_scope: Optional[str] = None
    sub: Optional[str] = None
    client_id: Optional[str] = None
    reason: Optional[str] = None
    error: Optional[str] = None
    exp: Optional[int] = None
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

    result = decode_and_validate_token(token, client_id=None)

    if isinstance(result, str):
        storage.log_audit(
            event_type="introspect_inactive",
            client_id=client_id,
            ip_address=client_ip,
            detail=f"Token introspection returned inactive: {result}, token_digest={_token_digest(token)}",
        )
        return IntrospectResponse(active=False)

    token_client = result.get("aud")
    if client_id and token_client != client_id:
        storage.log_audit(
            event_type="introspect_aud_mismatch",
            client_id=client_id,
            user_id=result.get("sub"),
            ip_address=client_ip,
            detail=f"Token audience '{token_client}' does not match requesting client '{client_id}', user={result.get('sub')}, jti={result.get('jti', '')}, token_digest={_token_digest(token)}",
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


@app.post("/token/verify")
def verify_token_access(
    request: Request,
    token: str = Form(...),
    required_scope: str = Form(...),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
):
    client_ip = _get_client_ip(request)

    if client_id and client_secret:
        if not storage.validate_client(client_id, client_secret):
            storage.log_audit(
                event_type="verify_failed",
                client_id=client_id,
                ip_address=client_ip,
                detail="client authentication failed for token verify",
            )
            raise HTTPException(status_code=401, detail="invalid_client")

    result = decode_and_validate_token(token, client_id=None)

    if isinstance(result, str):
        storage.log_audit(
            event_type="verify_inactive",
            client_id=client_id,
            ip_address=client_ip,
            detail=f"Token verify inactive: {result}, required_scope={required_scope}, token_digest={_token_digest(token)}",
        )
        error_reason_map = {
            "token_expired": "token is expired",
            "invalid_issuer": "token issuer is invalid",
            "invalid_signature": "token signature is invalid",
            "token_revoked": "token has been revoked",
            "missing_kid": "token missing kid header",
            "unknown_kid": "unknown signing key id",
        }
        reason = error_reason_map.get(result, f"token validation failed: {result}")
        return TokenVerifyResponse(
            allowed=False,
            active=False,
            required_scope=required_scope,
            reason=reason,
            error=result,
        )

    token_client = result.get("aud")
    if client_id and token_client != client_id:
        storage.log_audit(
            event_type="verify_aud_mismatch",
            client_id=client_id,
            user_id=result.get("sub"),
            ip_address=client_ip,
            detail=f"Token audience '{token_client}' does not match requesting client '{client_id}', user={result.get('sub')}, jti={result.get('jti', '')}, token_digest={_token_digest(token)}",
        )
        return TokenVerifyResponse(
            allowed=False,
            active=True,
            token_scope=result.get("scope"),
            required_scope=required_scope,
            sub=result.get("sub"),
            client_id=token_client,
            reason="token audience mismatch",
            error="invalid_audience",
            exp=result.get("exp"),
            jti=result.get("jti"),
        )

    token_scope_str = result.get("scope", "")
    token_scopes = set(token_scope_str.split()) if token_scope_str else set()
    required_scopes = set(required_scope.split())

    if not required_scopes.issubset(token_scopes):
        missing = required_scopes - token_scopes
        storage.log_audit(
            event_type="scope_insufficient",
            client_id=token_client,
            user_id=result.get("sub"),
            ip_address=client_ip,
            detail=f"Insufficient scope. Token has '{token_scope_str}', required '{required_scope}', missing: {missing}, jti={result.get('jti', '')}, token_digest={_token_digest(token)}",
        )
        return TokenVerifyResponse(
            allowed=False,
            active=True,
            token_scope=token_scope_str,
            required_scope=required_scope,
            sub=result.get("sub"),
            client_id=token_client,
            reason=f"insufficient scope: missing {missing}",
            error="scope_insufficient",
            exp=result.get("exp"),
            jti=result.get("jti"),
        )

    storage.log_audit(
        event_type="scope_granted",
        client_id=token_client,
        user_id=result.get("sub"),
        ip_address=client_ip,
        detail=f"Access granted. Token scope '{token_scope_str}' covers required '{required_scope}', jti={result.get('jti', '')}, token_digest={_token_digest(token)}",
    )

    return TokenVerifyResponse(
        allowed=True,
        active=True,
        token_scope=token_scope_str,
        required_scope=required_scope,
        sub=result.get("sub"),
        client_id=token_client,
        reason="access granted",
        exp=result.get("exp"),
        jti=result.get("jti"),
    )


@app.get("/.well-known/jwks.json")
def jwks_endpoint():
    return get_public_keys_jwks()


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
    start_time: Optional[str] = Query(None),
    end_time: Optional[str] = Query(None),
    only_failures: bool = Query(False),
    limit: int = Query(100, le=500),
    offset: int = Query(0, ge=0),
):
    client_ip = _get_client_ip(request)

    start_dt = None
    end_dt = None
    try:
        if start_time:
            if start_time.endswith("Z"):
                start_time = start_time[:-1] + "+00:00"
            start_dt = datetime.fromisoformat(start_time)
            if start_dt.tzinfo is None:
                start_dt = start_dt.replace(tzinfo=timezone.utc)
        if end_time:
            if end_time.endswith("Z"):
                end_time = end_time[:-1] + "+00:00"
            end_dt = datetime.fromisoformat(end_time)
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid time format: {e}. Use ISO 8601 (e.g., 2026-06-16T00:00:00Z)")

    failure_event_types = [
        "auth_code_replay", "refresh_token_reuse", "scope_violation",
        "pkce_verifier_mismatch", "pkce_missing_verifier", "introspect_failed",
        "introspect_aud_mismatch", "token_revoked", "verify_failed",
        "verify_aud_mismatch", "scope_insufficient", "auth_failed", "token_failed",
        "key_rotate_failed", "verify_inactive", "introspect_inactive",
    ]

    if only_failures and event_type:
        if event_type not in failure_event_types:
            return {"total": 0, "offset": offset, "limit": limit, "logs": [],
                    "failure_stats": {}, "summary": {"only_failures": True}}

    result = storage.get_audit_logs(
        event_type=event_type,
        client_id=client_id,
        user_id=user_id,
        start_time=start_dt,
        end_time=end_dt,
        limit=limit,
        offset=offset,
    )

    all_logs = result["logs"]
    if only_failures:
        all_logs = [log for log in all_logs if log.event_type in failure_event_types]
        total_failures = 0
        for et in failure_event_types:
            if event_type and event_type != et:
                continue
            r = storage.get_audit_logs(
                event_type=et, client_id=client_id, user_id=user_id,
                start_time=start_dt, end_time=end_dt, limit=1,
            )
            total_failures += r["total"]
        result["total"] = total_failures

    stats = {}
    for et in failure_event_types:
        if event_type and event_type != et:
            continue
        count_result = storage.get_audit_logs(
            event_type=et,
            client_id=client_id,
            user_id=user_id,
            start_time=start_dt,
            end_time=end_dt,
            limit=1,
        )
        stats[et] = count_result["total"]

    summary = dict(result.get("summary", {}))
    if only_failures:
        summary["only_failures"] = True

    return {
        "total": result["total"],
        "offset": result["offset"],
        "limit": result["limit"],
        "summary": summary,
        "failure_stats": stats,
        "logs": [
            {
                "id": log.id,
                "event_type": log.event_type,
                "timestamp": log.timestamp.isoformat(),
                "client_id": log.client_id,
                "user_id": log.user_id,
                "ip_address": log.ip_address,
                "detail": log.detail,
                "is_failure": log.event_type in failure_event_types,
                "failure_category": _failure_category(log.event_type),
            }
            for log in all_logs
        ],
    }


@app.get("/audit/failures")
def get_audit_failures(
    request: Request,
    client_id: Optional[str] = Query(None),
    user_id: Optional[str] = Query(None),
    start_time: Optional[str] = Query(None),
    end_time: Optional[str] = Query(None),
    limit: int = Query(50, le=500),
    offset: int = Query(0, ge=0),
):
    return get_audit_logs(
        request=request,
        client_id=client_id,
        user_id=user_id,
        start_time=start_time,
        end_time=end_time,
        only_failures=True,
        limit=limit,
        offset=offset,
    )


def _failure_category(event_type: str) -> str:
    categories = {
        "auth_code_replay": "attack_detection",
        "refresh_token_reuse": "attack_detection",
        "scope_violation": "scope_issue",
        "scope_insufficient": "scope_issue",
        "pkce_verifier_mismatch": "pkce_issue",
        "pkce_missing_verifier": "pkce_issue",
        "introspect_aud_mismatch": "client_mismatch",
        "verify_aud_mismatch": "client_mismatch",
        "introspect_failed": "auth_failure",
        "verify_failed": "auth_failure",
        "token_failed": "auth_failure",
        "auth_failed": "auth_failure",
        "verify_inactive": "token_inactive",
        "introspect_inactive": "token_inactive",
        "token_revoked": "token_revoked",
        "key_rotate_failed": "key_management",
    }
    return categories.get(event_type, "other")


@app.get("/.well-known/openid-configuration")
def discovery():
    base = "http://localhost:8000"
    return {
        "issuer": "oauth2-auth-server",
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "introspection_endpoint": f"{base}/introspect",
        "revocation_endpoint": f"{base}/revoke",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "registration_endpoint": f"{base}/register",
        "token_verification_endpoint": f"{base}/token/verify",
        "resource_endpoint": f"{base}/resource",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["plain", "S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
        "scopes_supported": ["read", "write", "admin", "profile"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }


@app.post("/admin/keys/rotate")
def rotate_signing_key(
    request: Request,
    new_kid: Optional[str] = Form(None),
    admin_secret: str = Form(...),
):
    if admin_secret != os.environ.get("OAUTH2_ADMIN_SECRET", "admin-secret-change-me"):
        raise HTTPException(status_code=403, detail="invalid admin secret")

    try:
        result = rotate_keys(new_kid)
    except ValueError as e:
        storage.log_audit(
            event_type="key_rotate_failed",
            ip_address=_get_client_ip(request),
            detail=f"Key rotation failed: {str(e)}",
        )
        raise HTTPException(status_code=400, detail=str(e))

    active_key = get_active_key()
    storage.log_audit(
        event_type="key_rotated",
        ip_address=_get_client_ip(request),
        detail=f"Signing key rotated. New active kid={active_key['kid']}, total keys={len(result['keys'])}",
    )

    info = get_rotation_info()
    return {
        "status": "rotated",
        "active_kid": active_key["kid"],
        "total_keys": len(result["keys"]),
        "rotation_info": info,
        "jwks": get_jwks(),
    }


@app.get("/admin/keys")
def list_signing_keys(
    request: Request,
):
    keys = get_key_info()
    info = get_rotation_info()

    keys_detail = []
    for k in keys:
        key_detail = {
            "kid": k["kid"],
            "alg": k["alg"],
            "status": "active" if k.get("active") else "rotated",
            "created_at": k.get("created_at"),
            "rotated_at": k.get("rotated_at"),
            "within_verification_window": is_key_within_verification_window(k, max_age_days=365),
            "age_days": None,
        }
        if k.get("created_at"):
            try:
                created = datetime.fromisoformat(k["created_at"])
                key_detail["age_days"] = (datetime.now(timezone.utc) - created).days
            except Exception:
                pass
        keys_detail.append(key_detail)

    return {
        "total": len(keys_detail),
        "rotation_summary": info,
        "keys": keys_detail,
    }


@app.get("/resource/read")
def resource_read(
    request: Request,
    payload: dict = Depends(_require_bearer),
):
    token_str = ""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token_str = auth_header[7:]

    token_scopes = set(payload.get("scope", "").split())
    if "read" not in token_scopes:
        storage.log_audit(
            event_type="scope_insufficient",
            client_id=payload.get("aud"),
            user_id=payload.get("sub"),
            ip_address=_get_client_ip(request),
            detail=f"/resource/read access denied. Token scope='{payload.get('scope')}', required='read', jti={payload.get('jti', '')}, token_digest={_token_digest(token_str) if token_str else 'unknown'}",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "scope_insufficient",
                "message": f"Token scope '{payload.get('scope')}' does not include 'read'",
                "required_scope": "read",
                "token_scope": payload.get("scope"),
            }
        )
    return {
        "resource": "sensitive-data",
        "data": {"message": "This is a protected read resource", "user": payload.get("sub"), "scope": payload.get("scope")},
        "accessed_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/resource/write")
def resource_write(
    request: Request,
    payload: dict = Depends(_require_bearer),
):
    token_str = ""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token_str = auth_header[7:]

    token_scopes = set(payload.get("scope", "").split())
    if "write" not in token_scopes:
        storage.log_audit(
            event_type="scope_insufficient",
            client_id=payload.get("aud"),
            user_id=payload.get("sub"),
            ip_address=_get_client_ip(request),
            detail=f"/resource/write access denied. Token scope='{payload.get('scope')}', required='write', jti={payload.get('jti', '')}, token_digest={_token_digest(token_str) if token_str else 'unknown'}",
        )
        raise HTTPException(
            status_code=403,
            detail={
                "error": "scope_insufficient",
                "message": f"Token scope '{payload.get('scope')}' does not include 'write'",
                "required_scope": "write",
                "token_scope": payload.get("scope"),
            }
        )
    return {
        "resource": "write-operation",
        "data": {"message": "Write operation accepted", "user": payload.get("sub"), "scope": payload.get("scope")},
        "accessed_at": datetime.now(timezone.utc).isoformat(),
    }


@app.on_event("startup")
async def startup_cleanup():
    import asyncio

    async def periodic_cleanup():
        while True:
            await asyncio.sleep(300)
            storage.cleanup_expired()

    asyncio.create_task(periodic_cleanup())
