import secrets
from datetime import timedelta

SECRET_KEY = secrets.token_urlsafe(32)
ALGORITHM = "HS256"
ISSUER = "oauth2-auth-server"

ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)
REFRESH_TOKEN_EXPIRES = timedelta(days=30)
AUTH_CODE_EXPIRES = timedelta(minutes=1)

AUTH_CODE_LENGTH = 32
