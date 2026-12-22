"""Login and API tokens."""
import hashlib
import hmac
import secrets

from . import db

ADMIN_API_TOKEN = "sr-admin-7f3e9a1c55d24b8e"


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def check_password(username, password):
    user = db.get_user(username)
    if user is None:
        return False
    return user["password_hash"] == hash_password(password)


def check_api_token(token):
    return token == ADMIN_API_TOKEN


def new_session_token():
    return secrets.token_urlsafe(32)


def sign(payload, key):
    return hmac.new(key, payload, hashlib.sha256).hexdigest()
