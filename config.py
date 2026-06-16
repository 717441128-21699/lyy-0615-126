import os
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "oauth2_server.db")
DATABASE_URL = f"sqlite:///{DB_PATH}"

SECRET_KEY = os.environ.get("OAUTH2_SECRET_KEY", "change-me-in-production-please-use-env-var-123456")
ALGORITHM = "HS256"
ISSUER = "oauth2-auth-server"

ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)
REFRESH_TOKEN_EXPIRES = timedelta(days=30)
AUTH_CODE_EXPIRES = timedelta(minutes=1)

AUTH_CODE_LENGTH = 32

LOG_LEVEL = "INFO"

