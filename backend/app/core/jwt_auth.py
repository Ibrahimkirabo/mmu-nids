from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Literal

import jwt

from .auth_store import AuthUser, get_user_by_username


Role = Literal["admin", "analyst", "viewer"]

JWT_ALG = os.getenv("NIDS_JWT_ALG", "HS256")
JWT_SECRET = os.getenv("NIDS_JWT_SECRET", "dev-secret-change-me")
JWT_EXPIRE_MINUTES = int(os.getenv("NIDS_JWT_EXPIRE_MINUTES", "480"))  # 8h default
JWT_ISSUER = os.getenv("NIDS_JWT_ISSUER", "mmu-nids")


def create_access_token(user: AuthUser) -> str:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=JWT_EXPIRE_MINUTES)

    payload = {
        "iss": JWT_ISSUER,
        "sub": user.username,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def decode_token(token: str) -> AuthUser:
    data = jwt.decode(
        token,
        JWT_SECRET,
        algorithms=[JWT_ALG],
        issuer=JWT_ISSUER,
        options={"require": ["exp", "sub"]},
    )
    username = data.get("sub")
    role = data.get("role")
    if not isinstance(username, str) or not isinstance(role, str):
        raise ValueError("invalid token payload")
    if role not in ("admin", "analyst", "viewer"):
        raise ValueError("invalid role in token payload")

    user = get_user_by_username(username)
    if user is None or not user.is_active:
        raise ValueError("user inactive or missing")
    if user.role != role:
        raise ValueError("token role mismatch")

    return user

