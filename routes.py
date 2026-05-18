import json
import time
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from functools import wraps

import bcrypt
import jwt
import requests
from flask import jsonify, request

from ai_service import call_groq
from config import Config
from filters import (
    admin_networking_only_check,
    input_gate,
    output_guard,
    run_intent_filter,
    should_run_output_guard,
)
from models import User, db


# ══════════════════════════════════════════════════════
# LOGIN RATE LIMITER
# ══════════════════════════════════════════════════════

class LoginRateLimiter:
    def __init__(self, max_attempts=5, window_seconds=60):
        self.max_attempts = max_attempts
        self.window = window_seconds
        self.attempts = defaultdict(list)

    def is_blocked(self, key):
        now = time.time()
        self.attempts[key] = [t for t in self.attempts[key] if now - t < self.window]
        return len(self.attempts[key]) >= self.max_attempts

    def record(self, key):
        self.attempts[key].append(time.time())


login_limiter = LoginRateLimiter(max_attempts=5, window_seconds=60)


# ══════════════════════════════════════════════════════
# JWT HELPERS
# ══════════════════════════════════════════════════════

def create_token(user):
    payload = {
        "sub": user.username,
        "role": user.role,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(hours=Config.JWT_EXPIRY_HOURS),
    }
    return jwt.encode(payload, Config.JWT_SECRET, algorithm="HS256")


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')

        if not auth_header.startswith('Bearer '):
            return jsonify({"error": "Missing or invalid authorization token"}), 401

        token = auth_header.split(' ', 1)[1]

        try:
            payload = jwt.decode(token, Config.JWT_SECRET, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired. Please login again."}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token. Please login again."}), 401

        user = User.query.filter_by(username=payload["sub"]).first()
        if not user:
            return jsonify({"error": "User not found"}), 401

        request.current_user = user
        return f(*args, **kwargs)

    return decorated


# ══════════════════════════════════════════════════════
# AUDIT LOGGER
# ══════════════════════════════════════════════════════

def audit_log(user, endpoint: str, intent: str, allowed: bool, meta: dict, commands: str = None):
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "user": user.username,
        "role": user.role,
        "endpoint": endpoint,
        "intent_len": len(intent),
        "allowed": allowed,
        "meta": meta,
    }

    if commands:
        entry["commands_len"] = len(commands)

    print(f"AUDIT {json.dumps(entry)}")


# ══════════════════════════════════════════════════════
# ROUTE REGISTRATION
# ══════════════════════════════════════════════════════

def register_routes(app):

    @app.route('/')
    def index():
        return app.send_static_file('nitaFE.html')

    @app.route('/api/health', methods=['GET'])
    def health():
        user_count = User.query.count()
        return jsonify({
            "status": "NITA backend is running",
            "users": user_count,
            "beta_cap": Config.BETA_USER_CAP,
            "slots_left": max(0, Config.BETA_USER_CAP - user_count),
        })

    # ── SIGNUP ───────────────────────────────────────
    @app.route('/api/signup', methods=['POST'])
    def signup():
        client_ip = request.remote_addr

        if login_limiter.is_blocked(f"signup:{client_ip}"):
            return jsonify({"error": "Too many attempts. Try again in a minute."}), 429

        login_limiter.record(f"signup:{client_ip}")

        data = request.get_json() or {}
        username = data.get('username', '').strip()
        password = data.get('password', '').strip()

        if not username or not password:
            return jsonify({"error": "Username and password are required"}), 400
        if len(username) < 3:
            return jsonify({"error": "Username must be at least 3 characters"}), 400
        if len(username) > 30:
            return jsonify({"error": "Username must be at most 30 characters"}), 400
        if len(password) < 6:
            return jsonify({"error": "Password must be at least 6 characters"}), 400

        user_count = User.query.count()
        if user_count >= Config.BETA_USER_CAP:
            return jsonify({"error": "Beta is full (100 users). Contact admin."}), 403

        if User.query.filter_by(username=username).first():
            return jsonify({"error": "Username already taken"}), 409

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        user = User(username=username, password=hashed, role='beta')

        db.session.add(user)
        db.session.commit()

        token = create_token(user)

        return jsonify({
            "message": f"Account created! Welcome to NITA beta, {username}.",
            "user": user.to_dict(),
            "token": token,
            "slots_left": max(0, Config.BETA_USER_CAP - User.query.count()),
        })

    # ── LOGIN ────────────────────────────────────────
    @app.route('/api/login', methods=['POST'])
    def login():
        client_ip = request.remote_addr

        if login_limiter.is_blocked(f"login:{client_ip}"):
            return jsonify({"error": "Too many login attempts. Try again in a minute."}), 429

        login_limiter.record(f"login:{client_ip}")

        data = request.get_json() or {}
        username = data.get('username', '').strip()
        password = data.get('password', '').strip()

        user = User.query.filter_by(username=username).first()

        if not user or not user.check_password(password):
            return jsonify({"error": "Invalid credentials. Access denied."}), 401

        token = create_token(user)

        return jsonify({"user": user.to_dict(), "token": token})

    # ── USER STATUS ──────────────────────────────────
    @app.route('/api/status', methods=['GET'])
    @token_required
    def status():
        return jsonify({"user": request.current_user.to_dict()})

    # ── ADMIN: LIST USERS ────────────────────────────
    @app.route('/api/admin/users', methods=['GET'])
    @token_required
    def list_users():
        if request.current_user.role != 'admin':
            return jsonify({"error": "Admin only"}), 403

        users = User.query.all()

        return jsonify({
            "users": [u.to_dict() for u in users],
            "total": len(users),
            "beta_cap": Config.BETA_USER_CAP,
            "slots_left": max(0, Config.BETA_USER_CAP - len(users)),
        })

    # ── ADMIN: RESET ONE USER ────────────────────────
    @app.route('/api/admin/reset/<target_username>', methods=['POST'])
    @token_required
    def reset_user(target_username):
        if request.current_user.role != 'admin':
            return jsonify({"error": "Admin only"}), 403

        target = User.query.filter_by(username=target_username).first()

        if not target:
            return jsonify({"error": "User not found"}), 404

        target.requests_m1 = 0
        target.requests_m2 = 0
        target.reset_at = datetime.now(timezone.utc)

        db.session.commit()

        return jsonify({
            "message": f"Counts reset for {target_username}",
            "reset_type": "single_user",
            "user": target.to_dict(),
        })

    # ── ADMIN: RESET ALL BETA/GUEST USERS ────────────
    @app.route('/api/admin/reset-all', methods=['POST'])
    @token_required
    def reset_all_users():
        if request.current_user.role != 'admin':
            return jsonify({"error": "Admin only"}), 403

        users = User.query.filter(User.role != 'admin').all()
        now = datetime.now(timezone.utc)

        for user in users:
            user.requests_m1 = 0
            user.requests_m2 = 0
            user.reset_at = now

        db.session.commit()

        return jsonify({
            "message": f"Counts reset for {len(users)} beta/guest users",
            "reset_type": "all_non_admin_users",
            "total_reset": len(users),
            "users": [user.to_dict() for user in users],
        })

    # ── CHECK INTENT ─────────────────────────────────
    @app.route('/api/check-intent', methods=['POST'])
    @token_required
    def check_intent():
        data = request.get_json() or {}
        intent = data.get('intent', '').strip()
        user = request.current_user

        if user.role != 'admin':
            ok, reason = input_gate(intent)
            if not ok:
                return jsonify({"error": reason}), 400

        if not intent:
            return jsonify({"is_multi": False, "intents": []})

        system_prompt = (
            "You are a network intent analyser. "
            "Determine whether the input contains MORE THAN ONE distinct network configuration task. "
            "Respond ONLY with valid JSON — no markdown, no explanation. "
            "Format: {\"is_multi\": true/false, \"intents\": [\"intent 1\", \"intent 2\"]} "
            "If is_multi is false, intents must be []."
        )

        try:
            raw = call_groq(system_prompt, intent, max_tokens=256)
            clean = raw.strip().lstrip('json').lstrip('').rstrip('').strip()
            result = json.loads(clean)
            return jsonify({
                "is_multi": bool(result.get("is_multi", False)),
                "intents": list(result.get("intents", [])),
            })
        except Exception as e:
            app.logger.warning(f"check-intent error: {e}")
            return jsonify({"is_multi": False, "intents": []})

    # ── TRANSLATE MODE 1 ─────────────────────────────
    @app.route('/api/translate', methods=['POST'])
    @token_required
    def translate():
        user = request.current_user

        if not user.can_request(1):
            return jsonify({
                "error": f"Daily limit reached for Mode 01 (resets in {user.reset_time_str()})",
                "limit": True,
                "reset_in": user.reset_time_str(),
            }), 429

        data = request.get_json() or {}
        intent = data.get('intent', '').strip()

        if not intent:
            return jsonify({"error": "No intent provided"}), 400

        if user.role == 'admin':
            allowed, rejection_msg, meta = admin_networking_only_check(intent)
        else:
            allowed, rejection_msg, meta = run_intent_filter(intent)

        audit_log(user, '/api/translate', intent, allowed, meta)

        if not allowed:
            return jsonify({"error": rejection_msg}), 422

        system_prompt = (
            "You are NITA, a Networking Intent Translator. "
            "Output ONLY raw Cisco IOS commands. "
            "Rules: 1. Start with 'enable' then 'configure terminal'. "
            "2. No markdown tags (no ). 3. End with 'do wr'."
        )

        try:
            commands = call_groq(system_prompt, intent)

            if should_run_output_guard(user):
                out_ok, out_reason = output_guard(commands)
                if not out_ok:
                    app.logger.warning(f"Output guard blocked for user={user.username}: {out_reason}")
                    return jsonify({"error": "Generated output failed safety validation. Please rephrase your request."}), 422

            user.consume(1)
            audit_log(user, '/api/translate', intent, True, meta, commands)

            return jsonify({"commands": commands, "user": user.to_dict()})

        except requests.exceptions.Timeout:
            return jsonify({"error": "Request timed out. Try again."}), 504
        except Exception as e:
            app.logger.error(f"Mode 1 translate error: {e}")
            return jsonify({"error": "Translation failed. Please try again."}), 500

    # ── TRANSLATE MODE 2 ─────────────────────────────
    @app.route('/api/translate-gns3', methods=['POST'])
    @token_required
    def translate_gns3():
        user = request.current_user

        if not user.can_request(2):
            return jsonify({
                "error": f"Daily limit reached for Mode 02 (resets in {user.reset_time_str()})",
                "limit": True,
                "reset_in": user.reset_time_str(),
            }), 429

        data = request.get_json() or {}
        intent = data.get('intent', '').strip()
        device_name = data.get('device', '').strip()

        if not intent or not device_name:
            return jsonify({"error": "Intent and device name are required"}), 400

        import re
        if not re.match(r'^[a-zA-Z0-9_\-]{1,64}$', device_name):
            return jsonify({"error": "Invalid device name. Use only letters, numbers, hyphens, and underscores."}), 400

        if user.role == 'admin':
            allowed, rejection_msg, meta = admin_networking_only_check(intent)
        else:
            allowed, rejection_msg, meta = run_intent_filter(intent)

        audit_log(user, '/api/translate-gns3', intent, allowed, meta)

        if not allowed:
            return jsonify({"error": rejection_msg}), 422

        system_prompt = (
            f"You are NITA, a Networking Intent Translator for device '{device_name}'. "
            "Output ONLY raw Cisco IOS startup-config commands. "
            "No markdown, no explanations. Just the commands."
        )

        try:
            commands = call_groq(system_prompt, intent)

            if should_run_output_guard(user):
                out_ok, out_reason = output_guard(commands)
                if not out_ok:
                    app.logger.warning(f"Output guard blocked for user={user.username}: {out_reason}")
                    return jsonify({"error": "Generated output failed safety validation. Please rephrase your request."}), 422

            user.consume(2)
            audit_log(user, '/api/translate-gns3', intent, True, meta, commands)

            return jsonify({
                "commands": commands,
                "device": device_name,
                "user": user.to_dict(),
            })

        except requests.exceptions.Timeout:
            return jsonify({"error": "Request timed out. Try again."}), 504
        except Exception as e:
            app.logger.error(f"Mode 2 translate error: {e}")
            return jsonify({"error": "Translation failed. Please try again."}), 500
