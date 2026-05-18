import os


class Config:
    # ── AI ───────────────────────────────────────────
    # Groq is used for network command generation.
    GROQ_API_KEY = os.getenv('GROQ_API_KEY')
    GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
    GROQ_MODEL = os.getenv('GROQ_MODEL', 'llama-3.3-70b-versatile')

    # ── APP / SECURITY ───────────────────────────────
    # SECRET_KEY is used by Flask.
    # JWT_SECRET is used to sign login tokens.
    SECRET_KEY = os.getenv('SECRET_KEY', os.urandom(32).hex())
    JWT_SECRET = os.getenv('JWT_SECRET', SECRET_KEY)
    JWT_EXPIRY_HOURS = int(os.getenv('JWT_EXPIRY_HOURS', '24'))
    FLASK_DEBUG = os.getenv('FLASK_DEBUG', 'false').lower() == 'true'
    ALLOWED_ORIGINS = os.getenv('ALLOWED_ORIGINS', 'http://localhost:5000').split(',')

    # ── DATABASE ─────────────────────────────────────
    # SQLite is used by default for the local prototype.
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL', 'sqlite:///nita.db')

    # ── USER LIMITS ──────────────────────────────────
    # guest = temporary user with low limits
    # beta  = registered beta user with higher limits
    # admin = unlimited, handled in models.py
    ROLE_LIMITS = {
        "guest": {1: 1, 2: 1},
        "beta": {1: 5, 2: 2},
    }

    # This alias keeps older code safe if anything still references GUEST_LIMITS.
    GUEST_LIMITS = ROLE_LIMITS["guest"]

    # Maximum characters allowed in a network intent.
    MAX_INTENT_LEN = int(os.getenv('MAX_INTENT_LEN', '2000'))

    # Maximum number of registered beta users.
    BETA_USER_CAP = int(os.getenv('BETA_USER_CAP', '100'))

    # ── DEFAULT ACCOUNTS ─────────────────────────────
    # Default admin account values come from .env when available.
    DEFAULT_ADMIN_USER = os.getenv('DEFAULT_ADMIN_USER', '21417594')
    DEFAULT_ADMIN_PASS = os.getenv('DEFAULT_ADMIN_PASS', 'change-this-password')
