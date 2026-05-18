# ── PASSWORD HASHING ────────────────────────────────
# bcrypt is used to securely hash and verify user passwords.
import bcrypt

# ── DATE / TIME TOOLS ───────────────────────────────
# These are used for the 24-hour request counter reset.
from datetime import datetime, timedelta, timezone

# ── DATABASE ORM ────────────────────────────────────
# SQLAlchemy is used to define and manage database tables.
from flask_sqlalchemy import SQLAlchemy

# ── PROJECT CONFIGURATION ───────────────────────────
# Config contains database settings, role limits, and default accounts.
from config import Config


# ── DATABASE OBJECT ─────────────────────────────────
# This object connects Flask with SQLAlchemy.
db = SQLAlchemy()


# ═════════════════════════════════════════════════════
# USER MODEL
# ═════════════════════════════════════════════════════
# This class represents the User table in the SQLite database.
# It stores usernames, password hashes, roles, request counters, and reset time.
class User(db.Model):

    # ── USER ID ──────────────────────────────────────
    # Primary key for each user.
    id = db.Column(db.Integer, primary_key=True)

    # ── USERNAME ─────────────────────────────────────
    # Unique username used for login.
    username = db.Column(db.String(80), unique=True, nullable=False)

    # ── PASSWORD HASH ────────────────────────────────
    # Stores bcrypt hash, not the plain password.
    password = db.Column(db.String(200), nullable=False)

    # ── ROLE ─────────────────────────────────────────
    # admin = unlimited
    # beta  = registered user with higher limits
    # guest = temporary/guest user with lower limits
    role = db.Column(db.String(20), default='guest')

    # ── MODE 1 COUNTER ───────────────────────────────
    # Counts how many Mode 1 translation requests the user used today.
    requests_m1 = db.Column(db.Integer, default=0)

    # ── MODE 2 COUNTER ───────────────────────────────
    # Counts how many Mode 2 GNS3 requests the user used today.
    requests_m2 = db.Column(db.Integer, default=0)

    # ── RESET TIMESTAMP ──────────────────────────────
    # Stores when the current 24-hour counter period started.
    reset_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    # ═════════════════════════════════════════════════
    # PASSWORD CHECK
    # ═════════════════════════════════════════════════
    # Compares the plain password entered by the user with the stored bcrypt hash.
    def check_password(self, plain):
        return bcrypt.checkpw(plain.encode(), self.password.encode())

    # ═════════════════════════════════════════════════
    # GET ROLE LIMITS
    # ═════════════════════════════════════════════════
    # Returns daily request limits for the current user's role.
    # Admin users are handled separately as unlimited.
    def _role_limits(self):
        return Config.ROLE_LIMITS.get(self.role, Config.ROLE_LIMITS['guest'])

    # ═════════════════════════════════════════════════
    # CAN REQUEST
    # ═════════════════════════════════════════════════
    # Checks whether the user still has attempts left for Mode 1 or Mode 2.
    def can_request(self, mode):
        # Reset counters first if 24 hours have passed.
        self._maybe_reset()

        # Admin users have unlimited attempts.
        if self.role == 'admin':
            return True

        # Get limits based on role: guest or beta.
        limits = self._role_limits()

        # Choose the correct used counter based on selected mode.
        used = self.requests_m1 if mode == 1 else self.requests_m2

        # Allow request only if used count is below role limit.
        return used < limits[mode]

    # ═════════════════════════════════════════════════
    # CONSUME REQUEST
    # ═════════════════════════════════════════════════
    # Adds one request to the correct counter after a successful translation.
    def consume(self, mode):
        # Reset counters first if needed.
        self._maybe_reset()

        # Admin usage is not counted.
        if self.role == 'admin':
            return

        # Increment Mode 1 or Mode 2 counter.
        if mode == 1:
            self.requests_m1 += 1
        else:
            self.requests_m2 += 1

        # Save the updated counter to the database.
        db.session.commit()

    # ═════════════════════════════════════════════════
    # REQUESTS LEFT
    # ═════════════════════════════════════════════════
    # Returns how many requests the user still has left for a mode.
    def requests_left(self, mode):
        # Reset counters first if 24 hours have passed.
        self._maybe_reset()

        # Admin users appear as unlimited in the UI.
        if self.role == 'admin':
            return 999

        # Get role-based limits.
        limits = self._role_limits()

        # Choose the correct used counter.
        used = self.requests_m1 if mode == 1 else self.requests_m2

        # Never return negative numbers.
        return max(0, limits[mode] - used)

    # ═════════════════════════════════════════════════
    # RESET TIME STRING
    # ═════════════════════════════════════════════════
    # Returns a readable time until counters reset, such as "5h 20m".
    def reset_time_str(self):
        # Make reset_at timezone-aware if it was stored without timezone.
        reset_aware = (
            self.reset_at.replace(tzinfo=timezone.utc)
            if self.reset_at.tzinfo is None
            else self.reset_at
        )

        # Counters reset 24 hours after reset_at.
        next_reset = reset_aware + timedelta(hours=24)

        # Calculate remaining time.
        delta = next_reset - datetime.now(timezone.utc)

        # If reset time already passed, show zero.
        if delta.total_seconds() <= 0:
            return "0h 0m"

        # Convert seconds to hours and minutes.
        hours = int(delta.total_seconds() // 3600)
        mins = int((delta.total_seconds() % 3600) // 60)

        return f"{hours}h {mins}m"

    # ═════════════════════════════════════════════════
    # MAYBE RESET COUNTERS
    # ═════════════════════════════════════════════════
    # Resets Mode 1 and Mode 2 counters when 24 hours have passed.
    def _maybe_reset(self):
        # Make reset_at timezone-aware if needed.
        reset_aware = (
            self.reset_at.replace(tzinfo=timezone.utc)
            if self.reset_at.tzinfo is None
            else self.reset_at
        )

        # Check if 24 hours passed since last reset.
        if datetime.now(timezone.utc) >= reset_aware + timedelta(hours=24):
            # Reset both mode counters.
            self.requests_m1 = 0
            self.requests_m2 = 0

            # Start a new 24-hour period.
            self.reset_at = datetime.now(timezone.utc)

            # Save reset to database.
            db.session.commit()

    # ═════════════════════════════════════════════════
    # TO DICTIONARY
    # ═════════════════════════════════════════════════
    # Converts the user object into JSON-friendly data for the frontend.
    def to_dict(self):
        # Reset counters first if needed.
        self._maybe_reset()

        # Admin users are displayed as unlimited.
        if self.role == 'admin':
            limit_m1 = 999
            limit_m2 = 999
        else:
            # Guest and beta users use role-based limits.
            limits = self._role_limits()
            limit_m1 = limits[1]
            limit_m2 = limits[2]

        # Return user data to frontend.
        return {
            "username": self.username,
            "role": self.role,
            "requests_m1": self.requests_m1,
            "requests_m2": self.requests_m2,
            "left_m1": self.requests_left(1),
            "left_m2": self.requests_left(2),
            "limit_m1": limit_m1,
            "limit_m2": limit_m2,
            "reset_in": self.reset_time_str(),
        }


# ═════════════════════════════════════════════════════
# CREATE DEFAULT USERS
# ═════════════════════════════════════════════════════
# This function creates the default admin and guest accounts if they do not exist.
def create_default_users():

    # ── CREATE DEFAULT ADMIN ─────────────────────────
    # The admin username and password come from Config / .env.
    if not User.query.filter_by(username=Config.DEFAULT_ADMIN_USER).first():
        # Hash the admin password before storing it.
        hashed = bcrypt.hashpw(
            Config.DEFAULT_ADMIN_PASS.encode(),
            bcrypt.gensalt()
        ).decode()

        # Create admin user with unlimited access.
        db.session.add(
            User(
                username=Config.DEFAULT_ADMIN_USER,
                password=hashed,
                role='admin'
            )
        )

        # Save admin user.
        db.session.commit()

        print(f"✓ Default admin created — username: {Config.DEFAULT_ADMIN_USER}")

    # ── CREATE DEFAULT GUEST ─────────────────────────
    # This account is used when the user clicks "Continue as guest".
    if not User.query.filter_by(username='guest').first():
        # Hash the guest password before storing it.
        hashed = bcrypt.hashpw(
            'guest'.encode(),
            bcrypt.gensalt()
        ).decode()

        # Create guest user with low daily limits.
        db.session.add(
            User(
                username='guest',
                password=hashed,
                role='guest'
            )
        )

        # Save guest user.
        db.session.commit()

        print("✓ Default guest created — username: guest | password: guest")
