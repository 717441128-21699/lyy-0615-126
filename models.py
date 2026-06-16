from pydantic import BaseModel
from datetime import datetime
from typing import Optional


class Client(BaseModel):
    client_id: str
    client_secret: str
    redirect_uris: list[str]
    allowed_scopes: list[str]
    client_name: str


class AuthCodeRecord(BaseModel):
    code: str
    client_id: str
    redirect_uri: str
    scope: str
    user_id: str
    created_at: datetime
    expires_at: datetime
    used: bool = False
    code_challenge: Optional[str] = None
    code_challenge_method: Optional[str] = None


class RefreshTokenRecord(BaseModel):
    token: str
    client_id: str
    user_id: str
    scope: str
    created_at: datetime
    expires_at: datetime
    revoked: bool = False
    previous_token: Optional[str] = None


class TokenBlacklistEntry(BaseModel):
    jti: str
    revoked_at: datetime
    expires_at: datetime
    reason: str = ""


class AuditLogEntry(BaseModel):
    id: Optional[int] = None
    event_type: str
    timestamp: datetime
    client_id: Optional[str] = None
    user_id: Optional[str] = None
    ip_address: Optional[str] = None
    detail: str = ""


class ClientRegistrationRequest(BaseModel):
    client_name: str
    redirect_uris: list[str]
    allowed_scopes: list[str]


class AuthorizeRequest(BaseModel):
    response_type: str
    client_id: str
    redirect_uri: str
    scope: str
    state: str
    user_id: str = ""
    code_challenge: Optional[str] = None
    code_challenge_method: Optional[str] = "S256"


class TokenRequest(BaseModel):
    grant_type: str
    code: Optional[str] = None
    redirect_uri: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    refresh_token: Optional[str] = None
    scope: Optional[str] = None
    code_verifier: Optional[str] = None
