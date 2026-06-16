import secrets
import threading
from datetime import datetime, timedelta, timezone
from models import Client, AuthCodeRecord, RefreshTokenRecord, TokenBlacklistEntry


class Storage:
    def __init__(self):
        self._lock = threading.Lock()
        self._clients: dict[str, Client] = {}
        self._auth_codes: dict[str, AuthCodeRecord] = {}
        self._refresh_tokens: dict[str, RefreshTokenRecord] = {}
        self._blacklist: dict[str, TokenBlacklistEntry] = {}

    def register_client(self, client_name: str, redirect_uris: list[str], allowed_scopes: list[str]) -> Client:
        client_id = secrets.token_urlsafe(16)
        client_secret = secrets.token_urlsafe(32)
        client = Client(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uris=redirect_uris,
            allowed_scopes=allowed_scopes,
            client_name=client_name,
        )
        with self._lock:
            self._clients[client_id] = client
        return client

    def get_client(self, client_id: str) -> Client | None:
        with self._lock:
            return self._clients.get(client_id)

    def validate_client(self, client_id: str, client_secret: str) -> bool:
        with self._lock:
            client = self._clients.get(client_id)
            if not client:
                return False
            return secrets.compare_digest(client.client_secret, client_secret)

    def store_auth_code(self, code: str, client_id: str, redirect_uri: str,
                        scope: str, user_id: str, ttl: timedelta) -> AuthCodeRecord:
        now = datetime.now(timezone.utc)
        record = AuthCodeRecord(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            user_id=user_id,
            created_at=now,
            expires_at=now + ttl,
        )
        with self._lock:
            self._auth_codes[code] = record
        return record

    def consume_auth_code(self, code: str, client_id: str, redirect_uri: str) -> AuthCodeRecord | str:
        with self._lock:
            record = self._auth_codes.get(code)
            if not record:
                return "invalid_code"
            if record.used:
                self._revoke_family(record.user_id, record.client_id)
                return "code_already_used"
            if datetime.now(timezone.utc) > record.expires_at:
                return "code_expired"
            if record.client_id != client_id:
                return "client_mismatch"
            if record.redirect_uri != redirect_uri:
                return "redirect_uri_mismatch"
            record.used = True
            self._auth_codes[code] = record
            return record

    def store_refresh_token(self, token: str, client_id: str, user_id: str,
                            scope: str, ttl: timedelta, previous_token: str | None = None) -> RefreshTokenRecord:
        now = datetime.now(timezone.utc)
        record = RefreshTokenRecord(
            token=token,
            client_id=client_id,
            user_id=user_id,
            scope=scope,
            created_at=now,
            expires_at=now + ttl,
            previous_token=previous_token,
        )
        with self._lock:
            self._refresh_tokens[token] = record
            if previous_token:
                old = self._refresh_tokens.get(previous_token)
                if old:
                    old.revoked = True
        return record

    def use_refresh_token(self, token: str, client_id: str) -> RefreshTokenRecord | str:
        with self._lock:
            record = self._refresh_tokens.get(token)
            if not record:
                return "invalid_refresh_token"
            if record.revoked:
                self._revoke_family(record.user_id, record.client_id)
                return "refresh_token_reused"
            if record.client_id != client_id:
                return "client_mismatch"
            if datetime.now(timezone.utc) > record.expires_at:
                return "refresh_token_expired"
            record.revoked = True
            return record

    def _revoke_family(self, user_id: str, client_id: str):
        for t, rec in self._refresh_tokens.items():
            if rec.user_id == user_id and rec.client_id == client_id:
                rec.revoked = True

    def add_to_blacklist(self, jti: str, expires_at: datetime, reason: str = ""):
        now = datetime.now(timezone.utc)
        entry = TokenBlacklistEntry(jti=jti, revoked_at=now, expires_at=expires_at, reason=reason)
        with self._lock:
            self._blacklist[jti] = entry

    def is_blacklisted(self, jti: str) -> bool:
        with self._lock:
            entry = self._blacklist.get(jti)
            return entry is not None

    def cleanup_expired(self):
        now = datetime.now(timezone.utc)
        with self._lock:
            self._auth_codes = {k: v for k, v in self._auth_codes.items() if v.expires_at > now}
            self._blacklist = {k: v for k, v in self._blacklist.items() if v.expires_at > now}
            self._refresh_tokens = {k: v for k, v in self._refresh_tokens.items() if v.expires_at > now or not v.revoked}


storage = Storage()
