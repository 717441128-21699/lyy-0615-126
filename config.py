import os
import json
import base64
from datetime import timedelta, datetime, timezone
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "oauth2_server.db")
DATABASE_URL = f"sqlite:///{DB_PATH}"

SECRET_KEY = os.environ.get("OAUTH2_SECRET_KEY", "change-me-in-production-please-use-env-var-123456")
ALGORITHM = "RS256"
ISSUER = "oauth2-auth-server"

ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)
REFRESH_TOKEN_EXPIRES = timedelta(days=30)
AUTH_CODE_EXPIRES = timedelta(minutes=1)

AUTH_CODE_LENGTH = 32

LOG_LEVEL = "INFO"

KEYS_FILE = os.path.join(BASE_DIR, "signing_keys.json")
CURRENT_KID = "key-2026-06"


def _int_to_bytes(n: int) -> bytes:
    byte_length = (n.bit_length() + 7) // 8
    return n.to_bytes(byte_length, byteorder='big')


def generate_rsa_keypair(kid: str):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    public_numbers = public_key.public_numbers()
    n = base64.urlsafe_b64encode(_int_to_bytes(public_numbers.n)).rstrip(b'=').decode('ascii')
    e = base64.urlsafe_b64encode(_int_to_bytes(public_numbers.e)).rstrip(b'=').decode('ascii')
    return {
        "kid": kid,
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "n": n,
        "e": e,
        "private_pem": private_pem,
        "public_pem": public_pem,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "active": True
    }


def load_or_create_keys():
    if os.path.exists(KEYS_FILE):
        try:
            with open(KEYS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                return data
        except Exception:
            pass
    keys = []
    key = generate_rsa_keypair(CURRENT_KID)
    keys.append(key)
    with open(KEYS_FILE, 'w', encoding='utf-8') as f:
        json.dump({"keys": keys}, f, indent=2)
    return {"keys": keys}


def rotate_keys(new_kid: str = None):
    data = load_or_create_keys()
    existing_keys = data.get("keys", [])

    if not new_kid:
        new_kid = f"key-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    else:
        for k in existing_keys:
            if k["kid"] == new_kid:
                raise ValueError(f"kid '{new_kid}' already exists. Cannot create duplicate key id.")

    rotated_at = datetime.now(timezone.utc).isoformat()
    for k in existing_keys:
        if k["active"]:
            k["active"] = False
            k["rotated_at"] = rotated_at

    new_key = generate_rsa_keypair(new_kid)
    existing_keys.insert(0, new_key)
    with open(KEYS_FILE, 'w', encoding='utf-8') as f:
        json.dump({"keys": existing_keys}, f, indent=2)
    return {"keys": existing_keys}


def get_key_info(kid: str = None):
    keys_data = load_or_create_keys()
    keys = keys_data.get("keys", [])
    if kid:
        for k in keys:
            if k["kid"] == kid:
                return k
        return None
    return keys


def is_key_within_verification_window(key_data: dict, max_age_days: int = 365) -> bool:
    if not key_data.get("created_at"):
        return True
    try:
        created = datetime.fromisoformat(key_data["created_at"])
        age = datetime.now(timezone.utc) - created
        return age.days <= max_age_days
    except Exception:
        return True


def get_rotation_info():
    keys_data = load_or_create_keys()
    keys = keys_data.get("keys", [])
    active = None
    rotated_keys = []
    for k in keys:
        if k.get("active"):
            active = k
        else:
            rotated_keys.append(k)

    last_rotation = None
    if rotated_keys and rotated_keys[0].get("rotated_at"):
        last_rotation = rotated_keys[0]["rotated_at"]
    elif active and active.get("created_at") and len(keys) > 1:
        for k in rotated_keys:
            if k.get("rotated_at"):
                last_rotation = k["rotated_at"]
                break

    return {
        "active_kid": active["kid"] if active else None,
        "active_created_at": active.get("created_at") if active else None,
        "total_keys": len(keys),
        "last_rotation_at": last_rotation,
        "active_key_age_days": _days_since(active.get("created_at")) if active else None,
        "oldest_key_age_days": _days_since(keys[-1].get("created_at")) if keys else None,
    }


def _days_since(iso_str: str | None) -> int | None:
    if not iso_str:
        return None
    try:
        dt = datetime.fromisoformat(iso_str)
        delta = datetime.now(timezone.utc) - dt
        return delta.days
    except Exception:
        return None


def get_active_key():
    keys_data = load_or_create_keys()
    for k in keys_data.get("keys", []):
        if k["active"]:
            return k
    return keys_data["keys"][0] if keys_data.get("keys") else None


def get_key_by_kid(kid: str):
    keys_data = load_or_create_keys()
    for k in keys_data.get("keys", []):
        if k["kid"] == kid:
            return k
    return None


def get_jwks():
    keys_data = load_or_create_keys()
    jwks_keys = []
    for k in keys_data.get("keys", []):
        entry = {
            "kty": k["kty"],
            "use": k["use"],
            "alg": k["alg"],
            "kid": k["kid"],
            "n": k["n"],
            "e": k["e"],
            "status": "active" if k.get("active") else "rotated",
        }
        jwks_keys.append(entry)
    return {"keys": jwks_keys}


SIGNING_KEYS = load_or_create_keys()
