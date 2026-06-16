import secrets
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Depends, Query, Form
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional

from config import AUTH_CODE_EXPIRES, AUTH_CODE_LENGTH, REFRESH_TOKEN_EXPIRES
from models import ClientRegistrationRequest
from storage import storage
from jwt_utils import create_access_token, decode_and_validate_token

app = FastAPI(title="OAuth2 Authorization Server", version="1.0.0")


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


def _parse_scope(requested_scope: str, allowed_scopes: list[str]) -> list[str]:
    scopes = requested_scope.split()
    denied = [s for s in scopes if s not in allowed_scopes]
    if denied:
        raise HTTPException(status_code=400, detail=f"requested scopes not allowed: {denied}")
    return scopes


@app.post("/register")
def register_client(req: ClientRegistrationRequest):
    client = storage.register_client(
        client_name=req.client_name,
        redirect_uris=req.redirect_uris,
        allowed_scopes=req.allowed_scopes,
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
    response_type: str = Query(...),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query(...),
    state: str = Query(...),
    user_id: str = Query("user-001"),
):
    if response_type != "code":
        return JSONResponse(status_code=400, content={"error": "unsupported_response_type"})

    client = storage.get_client(client_id)
    if not client:
        return JSONResponse(status_code=400, content={"error": "invalid_client"})

    if redirect_uri not in client.redirect_uris:
        return JSONResponse(status_code=400, content={"error": "invalid_redirect_uri"})

    _parse_scope(scope, client.allowed_scopes)

    code = secrets.token_urlsafe(AUTH_CODE_LENGTH)
    storage.store_auth_code(
        code=code,
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=scope,
        user_id=user_id,
        ttl=AUTH_CODE_EXPIRES,
    )

    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(url=f"{redirect_uri}{sep}code={code}&state={state}", status_code=302)


@app.post("/token")
def token_endpoint(
    grant_type: str = Form(...),
    code: Optional[str] = Form(None),
    redirect_uri: Optional[str] = Form(None),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    scope: Optional[str] = Form(None),
):
    if grant_type == "authorization_code":
        return _handle_authorization_code_grant(code, redirect_uri, client_id, client_secret)
    elif grant_type == "refresh_token":
        return _handle_refresh_token_grant(refresh_token, client_id, client_secret, scope)
    else:
        raise HTTPException(status_code=400, detail="unsupported_grant_type")


def _handle_authorization_code_grant(code, redirect_uri, client_id, client_secret):
    if not code or not redirect_uri or not client_id or not client_secret:
        raise HTTPException(status_code=400, detail="missing_required_parameter")

    if not storage.validate_client(client_id, client_secret):
        raise HTTPException(status_code=401, detail="invalid_client")

    result = storage.consume_auth_code(code, client_id, redirect_uri)
    if isinstance(result, str):
        error_map = {
            "invalid_code": ("invalid_grant", 400),
            "code_already_used": ("invalid_grant - possible attack detected, token family revoked", 403),
            "code_expired": ("invalid_grant - authorization code expired", 400),
            "client_mismatch": ("invalid_grant - client_id mismatch", 403),
            "redirect_uri_mismatch": ("invalid_grant - redirect_uri mismatch", 403),
        }
        error_detail, status = error_map.get(result, ("invalid_grant", 400))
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

    return TokenResponse(
        access_token=access_token,
        expires_in=int((exp - datetime.now(timezone.utc)).total_seconds()),
        refresh_token=refresh_tok,
        scope=auth_record.scope,
    )


def _handle_refresh_token_grant(refresh_token_str, client_id, client_secret, requested_scope):
    if not refresh_token_str or not client_id or not client_secret:
        raise HTTPException(status_code=400, detail="missing_required_parameter")

    if not storage.validate_client(client_id, client_secret):
        raise HTTPException(status_code=401, detail="invalid_client")

    result = storage.use_refresh_token(refresh_token_str, client_id)
    if isinstance(result, str):
        if result == "refresh_token_reused":
            raise HTTPException(status_code=403, detail="refresh token reuse detected - entire token family revoked")
        error_map = {
            "invalid_refresh_token": ("invalid_grant", 400),
            "client_mismatch": ("invalid_grant - client_id mismatch", 403),
            "refresh_token_expired": ("invalid_grant - refresh token expired", 400),
        }
        error_detail, status = error_map.get(result, ("invalid_grant", 400))
        raise HTTPException(status_code=status, detail=error_detail)

    old_record = result

    new_scope = requested_scope if requested_scope else old_record.scope
    if requested_scope:
        client = storage.get_client(client_id)
        if client:
            _parse_scope(new_scope, client.allowed_scopes)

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

    return TokenResponse(
        access_token=access_token,
        expires_in=int((exp - datetime.now(timezone.utc)).total_seconds()),
        refresh_token=new_refresh,
        scope=new_scope,
    )


@app.post("/introspect")
def introspect_token(
    token: str = Form(...),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
):
    if client_id and client_secret:
        if not storage.validate_client(client_id, client_secret):
            raise HTTPException(status_code=401, detail="invalid_client")

    result = decode_and_validate_token(token, client_id=client_id)
    if isinstance(result, str):
        return IntrospectResponse(active=False)

    return IntrospectResponse(
        active=True,
        sub=result.get("sub"),
        client_id=result.get("aud"),
        scope=result.get("scope"),
        exp=result.get("exp"),
        iat=result.get("iat"),
        iss=result.get("iss"),
        jti=result.get("jti"),
    )


@app.post("/revoke")
def revoke_token(
    token: str = Form(...),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
):
    if client_id and client_secret:
        if not storage.validate_client(client_id, client_secret):
            raise HTTPException(status_code=401, detail="invalid_client")

    result = decode_and_validate_token(token, client_id=client_id)
    if isinstance(result, str):
        return JSONResponse(status_code=200, content={"status": "ok"})

    jti = result.get("jti")
    exp = datetime.fromtimestamp(result["exp"], tz=timezone.utc)
    if jti:
        storage.add_to_blacklist(jti=jti, expires_at=exp, reason="user_revocation")

    return JSONResponse(status_code=200, content={"status": "revoked"})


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
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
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
