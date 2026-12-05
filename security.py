from argon2.exceptions import VerificationError, VerifyMismatchError, InvalidHashError
from typing import Any
import jwt
from config import settings
from argon2 import PasswordHasher
import uuid
import secrets
import hashlib
import datetime

ph = PasswordHasher()

def check_token(token_str: str) -> dict[str, Any]:
    return jwt.decode(
        token_str,
        settings.SECRET,
        algorithms=[settings.ALGORITHM],
        options={"require": ["sub", "role", "jti", "iat", "exp"]},
    )

def generate_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def create_access_token(user_id: str, role: str) -> str:
    now: datetime.datetime = datetime.datetime.now(datetime.timezone.utc)
    payload: dict[str, Any | str | datetime.datetime] = {'sub': user_id, 'role': role, 'jti': str(uuid.uuid4()), 'iat': now, 'exp': now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)}
    return jwt.encode(payload, settings.SECRET, algorithm=settings.ALGORITHM)

def hash_password(password: str) -> str:
    hash = ph.hash(password)
    return hash

def verify_password(hash_inp: str, password) -> bool:
    try:
        check = ph.verify(hash_inp, password)
        return check
    except (VerificationError, VerifyMismatchError, InvalidHashError):
        return False

def hash_token(raw_token: str) -> str:
    raw = raw_token.encode('utf-8')
    raw = hashlib.sha256(raw).hexdigest()
    return raw