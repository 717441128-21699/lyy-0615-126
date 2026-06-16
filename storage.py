import json
import secrets
import hashlib
import base64
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import create_engine, Column, String, Integer, Boolean, DateTime, Text, Index
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.exc import IntegrityError

from config import DATABASE_URL
from models import (
    Client, AuthCodeRecord, RefreshTokenRecord, TokenBlacklistEntry, AuditLogEntry
)

Base = declarative_base()


def _to_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class ClientModel(Base):
    __tablename__ = "clients"
    client_id = Column(String(64), primary_key=True)
    client_secret = Column(String(128), nullable=False)
    client_name = Column(String(128), nullable=False)
    redirect_uris_json = Column(Text, nullable=False)
    allowed_scopes_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    @property
    def redirect_uris(self) -> list[str]:
        return json.loads(self.redirect_uris_json)

    @property
    def allowed_scopes(self) -> list[str]:
        return json.loads(self.allowed_scopes_json)

    def to_pydantic(self) -> Client:
        return Client(
            client_id=self.client_id,
            client_secret=self.client_secret,
            redirect_uris=self.redirect_uris,
            allowed_scopes=self.allowed_scopes,
            client_name=self.client_name,
        )


class AuthCodeModel(Base):
    __tablename__ = "auth_codes"
    code = Column(String(128), primary_key=True)
    client_id = Column(String(64), index=True, nullable=False)
    redirect_uri = Column(String(512), nullable=False)
    scope = Column(String(256), nullable=False)
    user_id = Column(String(64), index=True, nullable=False)
    created_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, index=True, nullable=False)
    used = Column(Boolean, default=False, index=True)
    code_challenge = Column(String(128), nullable=True)
    code_challenge_method = Column(String(16), nullable=True)

    def to_pydantic(self) -> AuthCodeRecord:
        return AuthCodeRecord(
            code=self.code,
            client_id=self.client_id,
            redirect_uri=self.redirect_uri,
            scope=self.scope,
            user_id=self.user_id,
            created_at=_to_aware(self.created_at),
            expires_at=_to_aware(self.expires_at),
            used=self.used,
            code_challenge=self.code_challenge,
            code_challenge_method=self.code_challenge_method,
        )


class RefreshTokenModel(Base):
    __tablename__ = "refresh_tokens"
    token = Column(String(128), primary_key=True)
    client_id = Column(String(64), index=True, nullable=False)
    user_id = Column(String(64), index=True, nullable=False)
    scope = Column(String(256), nullable=False)
    created_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, index=True, nullable=False)
    revoked = Column(Boolean, default=False, index=True)
    previous_token = Column(String(128), nullable=True, index=True)


class BlacklistModel(Base):
    __tablename__ = "token_blacklist"
    jti = Column(String(64), primary_key=True)
    revoked_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, index=True, nullable=False)
    reason = Column(String(256), default="")


class AuditLogModel(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    event_type = Column(String(64), index=True, nullable=False)
    timestamp = Column(DateTime, index=True, nullable=False)
    client_id = Column(String(64), index=True, nullable=True)
    user_id = Column(String(64), index=True, nullable=True)
    ip_address = Column(String(64), nullable=True)
    detail = Column(Text, default="")

    __table_args__ = (
        Index("ix_audit_timestamp", "timestamp"),
        Index("ix_audit_event_type", "event_type"),
    )

    def to_pydantic(self) -> AuditLogEntry:
        return AuditLogEntry(
            id=self.id,
            event_type=self.event_type,
            timestamp=_to_aware(self.timestamp),
            client_id=self.client_id,
            user_id=self.user_id,
            ip_address=self.ip_address,
            detail=self.detail,
        )


engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    Base.metadata.create_all(bind=engine)


class Storage:
    def __init__(self):
        init_db()

    def _get_session(self):
        return SessionLocal()

    def register_client(self, client_name: str, redirect_uris: list[str], allowed_scopes: list[str]) -> Client:
        session = self._get_session()
        try:
            client_id = secrets.token_urlsafe(16)
            client_secret = secrets.token_urlsafe(32)
            model = ClientModel(
                client_id=client_id,
                client_secret=client_secret,
                client_name=client_name,
                redirect_uris_json=json.dumps(redirect_uris),
                allowed_scopes_json=json.dumps(allowed_scopes),
            )
            session.add(model)
            session.commit()
            return model.to_pydantic()
        finally:
            session.close()

    def get_client(self, client_id: str) -> Client | None:
        session = self._get_session()
        try:
            model = session.query(ClientModel).filter(ClientModel.client_id == client_id).first()
            return model.to_pydantic() if model else None
        finally:
            session.close()

    def validate_client(self, client_id: str, client_secret: str) -> bool:
        session = self._get_session()
        try:
            model = session.query(ClientModel).filter(ClientModel.client_id == client_id).first()
            if not model:
                return False
            return secrets.compare_digest(model.client_secret, client_secret)
        finally:
            session.close()

    def store_auth_code(self, code: str, client_id: str, redirect_uri: str,
                        scope: str, user_id: str, ttl: timedelta,
                        code_challenge: str | None = None,
                        code_challenge_method: str | None = None) -> AuthCodeRecord:
        session = self._get_session()
        try:
            now = datetime.now(timezone.utc)
            model = AuthCodeModel(
                code=code,
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                user_id=user_id,
                created_at=now,
                expires_at=now + ttl,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
            )
            session.add(model)
            session.commit()
            return model.to_pydantic()
        finally:
            session.close()

    def get_auth_code(self, code: str) -> AuthCodeRecord | None:
        session = self._get_session()
        try:
            record = session.query(AuthCodeModel).filter(AuthCodeModel.code == code).first()
            return record.to_pydantic() if record else None
        finally:
            session.close()

    def consume_auth_code(self, code: str, client_id: str, redirect_uri: str,
                          code_verifier: str | None = None) -> AuthCodeRecord | str:
        session = self._get_session()
        try:
            now = datetime.now(timezone.utc)
            record = session.query(AuthCodeModel).filter(AuthCodeModel.code == code).with_for_update().first()
            if not record:
                return "invalid_code"
            if record.used:
                self._revoke_family(session, record.user_id, record.client_id)
                session.commit()
                self.log_audit(
                    event_type="auth_code_replay",
                    client_id=record.client_id,
                    user_id=record.user_id,
                    detail=f"Authorization code {code[:8]}... was reused. Token family revoked.",
                )
                return "code_already_used"
            if _to_aware(record.expires_at) < now:
                return "code_expired"
            if record.client_id != client_id:
                return "client_mismatch"
            if record.redirect_uri != redirect_uri:
                return "redirect_uri_mismatch"

            if record.code_challenge:
                if not code_verifier:
                    self.log_audit(
                        event_type="pkce_missing_verifier",
                        client_id=client_id,
                        user_id=record.user_id,
                        detail="code_challenge was provided but code_verifier missing in token exchange",
                    )
                    return "missing_code_verifier"
                if not self._verify_pkce(code_verifier, record.code_challenge, record.code_challenge_method):
                    self.log_audit(
                        event_type="pkce_verifier_mismatch",
                        client_id=client_id,
                        user_id=record.user_id,
                        detail="code_verifier failed to match code_challenge",
                    )
                    return "invalid_code_verifier"

            record.used = True
            session.commit()
            return record.to_pydantic()
        finally:
            session.close()

    def _verify_pkce(self, verifier: str, challenge: str, method: str | None) -> bool:
        method = method or "S256"
        if method == "plain":
            return secrets.compare_digest(verifier, challenge)
        elif method == "S256":
            digest = hashlib.sha256(verifier.encode("ascii")).digest()
            encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            return secrets.compare_digest(encoded, challenge)
        return False

    def store_refresh_token(self, token: str, client_id: str, user_id: str,
                            scope: str, ttl: timedelta, previous_token: str | None = None) -> RefreshTokenRecord:
        session = self._get_session()
        try:
            now = datetime.now(timezone.utc)
            model = RefreshTokenModel(
                token=token,
                client_id=client_id,
                user_id=user_id,
                scope=scope,
                created_at=now,
                expires_at=now + ttl,
                previous_token=previous_token,
            )
            session.add(model)
            if previous_token:
                old = session.query(RefreshTokenModel).filter(
                    RefreshTokenModel.token == previous_token
                ).first()
                if old:
                    old.revoked = True
            session.commit()
            return RefreshTokenRecord(
                token=model.token,
                client_id=model.client_id,
                user_id=model.user_id,
                scope=model.scope,
                created_at=model.created_at,
                expires_at=model.expires_at,
                revoked=model.revoked,
                previous_token=model.previous_token,
            )
        finally:
            session.close()

    def get_refresh_token(self, token: str) -> RefreshTokenRecord | None:
        session = self._get_session()
        try:
            record = session.query(RefreshTokenModel).filter(RefreshTokenModel.token == token).first()
            if not record:
                return None
            return RefreshTokenRecord(
                token=record.token,
                client_id=record.client_id,
                user_id=record.user_id,
                scope=record.scope,
                created_at=_to_aware(record.created_at),
                expires_at=_to_aware(record.expires_at),
                revoked=record.revoked,
                previous_token=record.previous_token,
            )
        finally:
            session.close()

    def use_refresh_token(self, token: str, client_id: str) -> RefreshTokenRecord | str:
        session = self._get_session()
        try:
            now = datetime.now(timezone.utc)
            record = session.query(RefreshTokenModel).filter(
                RefreshTokenModel.token == token
            ).with_for_update().first()
            if not record:
                return "invalid_refresh_token"
            if record.revoked:
                self._revoke_family(session, record.user_id, record.client_id)
                session.commit()
                self.log_audit(
                    event_type="refresh_token_reuse",
                    client_id=record.client_id,
                    user_id=record.user_id,
                    detail=f"Refresh token {token[:8]}... was reused. Entire token family revoked.",
                )
                return "refresh_token_reused"
            if record.client_id != client_id:
                return "client_mismatch"
            if _to_aware(record.expires_at) < now:
                return "refresh_token_expired"

            record.revoked = True
            session.commit()
            return RefreshTokenRecord(
                token=record.token,
                client_id=record.client_id,
                user_id=record.user_id,
                scope=record.scope,
                created_at=record.created_at,
                expires_at=record.expires_at,
                revoked=record.revoked,
                previous_token=record.previous_token,
            )
        finally:
            session.close()

    def _revoke_family(self, session, user_id: str, client_id: str):
        session.query(RefreshTokenModel).filter(
            RefreshTokenModel.user_id == user_id,
            RefreshTokenModel.client_id == client_id,
        ).update({"revoked": True}, synchronize_session=False)

    def add_to_blacklist(self, jti: str, expires_at: datetime, reason: str = ""):
        session = self._get_session()
        try:
            now = datetime.now(timezone.utc)
            entry = BlacklistModel(
                jti=jti,
                revoked_at=now,
                expires_at=expires_at,
                reason=reason,
            )
            session.add(entry)
            session.commit()
        except IntegrityError:
            session.rollback()
        finally:
            session.close()

    def is_blacklisted(self, jti: str) -> bool:
        session = self._get_session()
        try:
            entry = session.query(BlacklistModel).filter(BlacklistModel.jti == jti).first()
            return entry is not None
        finally:
            session.close()

    def log_audit(self, event_type: str, client_id: str | None = None,
                  user_id: str | None = None, ip_address: str | None = None,
                  detail: str = ""):
        session = self._get_session()
        try:
            now = datetime.now(timezone.utc)
            log = AuditLogModel(
                event_type=event_type,
                timestamp=now,
                client_id=client_id,
                user_id=user_id,
                ip_address=ip_address,
                detail=detail,
            )
            session.add(log)
            session.commit()
        finally:
            session.close()

    def get_audit_logs(self, event_type: str | None = None,
                       client_id: str | None = None,
                       user_id: str | None = None,
                       start_time: datetime | None = None,
                       end_time: datetime | None = None,
                       limit: int = 100,
                       offset: int = 0) -> dict:
        session = self._get_session()
        try:
            query = session.query(AuditLogModel).order_by(AuditLogModel.timestamp.desc())
            if event_type:
                query = query.filter(AuditLogModel.event_type == event_type)
            if client_id:
                query = query.filter(AuditLogModel.client_id == client_id)
            if user_id:
                query = query.filter(AuditLogModel.user_id == user_id)
            if start_time:
                naive_start = start_time.replace(tzinfo=None) if start_time.tzinfo else start_time
                query = query.filter(AuditLogModel.timestamp >= naive_start)
            if end_time:
                naive_end = end_time.replace(tzinfo=None) if end_time.tzinfo else end_time
                query = query.filter(AuditLogModel.timestamp <= naive_end)

            total = query.count()
            models = query.offset(offset).limit(limit).all()

            summary = {}
            if event_type:
                summary["filtered_by_event_type"] = event_type
            if client_id:
                summary["filtered_by_client_id"] = client_id

            return {
                "total": total,
                "offset": offset,
                "limit": limit,
                "summary": summary,
                "logs": [m.to_pydantic() for m in models]
            }
        finally:
            session.close()

    def cleanup_expired(self):
        session = self._get_session()
        try:
            now = datetime.now(timezone.utc)
            naive_now = datetime.utcnow()
            session.query(AuthCodeModel).filter(AuthCodeModel.expires_at < naive_now).delete()
            session.query(BlacklistModel).filter(BlacklistModel.expires_at < naive_now).delete()
            session.query(RefreshTokenModel).filter(
                RefreshTokenModel.expires_at < naive_now,
                RefreshTokenModel.revoked == True,
            ).delete()
            session.commit()
        finally:
            session.close()


storage = Storage()
