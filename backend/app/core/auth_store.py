from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Literal

import bcrypt


Role = Literal["admin", "analyst", "viewer"]


@dataclass(frozen=True)
class AuthUser:
    username: str
    email: str | None
    role: Role
    password_hash: str
    is_active: bool = True


ROOT = Path(__file__).resolve().parents[3]
USER_DB_PATH = ROOT / "data" / "users.json"


def _load_all_users() -> list[dict[str, object]]:
    if not USER_DB_PATH.exists():
        return []
    raw = USER_DB_PATH.read_text(encoding="utf-8")
    if not raw.strip():
        return []
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        # Treat malformed user DB as empty so startup can reseed defaults.
        return []
    if isinstance(payload, dict) and isinstance(payload.get("users"), list):
        return payload["users"]  # type: ignore[return-value]
    return []


def _save_all_users(users: list[dict[str, object]]) -> None:
    USER_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    USER_DB_PATH.write_text(
        json.dumps({"users": users}, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def password_to_hash(password: str) -> str:
    pw_bytes = password.encode("utf-8")
    hashed = bcrypt.hashpw(pw_bytes, bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    pw_bytes = password.encode("utf-8")
    hash_bytes = password_hash.encode("utf-8")
    return bcrypt.checkpw(pw_bytes, hash_bytes)


def ensure_default_users() -> None:
    """
    Seed an initial user store so you can run and test immediately.

    - Admin username/password defaults to: admin / admin123
    - Optional overrides via env:
      - NIDS_ADMIN_USERNAME
      - NIDS_ADMIN_PASSWORD
    """

    users = _load_all_users()
    usernames = {u.get("username") for u in users if isinstance(u, dict)}

    admin_username = os.getenv("NIDS_ADMIN_USERNAME", "admin")
    admin_password = os.getenv("NIDS_ADMIN_PASSWORD", "admin123")

    if admin_username not in usernames:
        users.append(
            {
                "username": admin_username,
                "email": None,
                "role": "admin",
                "password_hash": password_to_hash(admin_password),
                "is_active": True,
            }
        )

    # Optional analyst/viewer seeds (same default password) for UI testing.
    default_pw = os.getenv("NIDS_DEFAULT_USER_PASSWORD", "admin123")
    for u, role in [("analyst", "analyst"), ("viewer", "viewer")]:
        if u not in usernames:
            users.append(
                {
                    "username": u,
                    "email": None,
                    "role": role,
                    "password_hash": password_to_hash(default_pw),
                    "is_active": True,
                }
            )

    _save_all_users(users)


def get_user_by_username(username: str) -> AuthUser | None:
    users = _load_all_users()
    for u in users:
        if not isinstance(u, dict):
            continue
        if u.get("username") != username:
            continue

        role = u.get("role", "viewer")
        if role not in ("admin", "analyst", "viewer"):
            continue

        password_hash = u.get("password_hash")
        if not isinstance(password_hash, str):
            continue

        email = u.get("email")
        if email is not None and not isinstance(email, str):
            email = None

        is_active = u.get("is_active", True)
        if not isinstance(is_active, bool):
            is_active = True

        return AuthUser(
            username=username,
            email=email,
            role=role,  # type: ignore[arg-type]
            password_hash=password_hash,
            is_active=is_active,
        )

    return None


def get_user_by_email(email: str) -> AuthUser | None:
    users = _load_all_users()
    for u in users:
        if not isinstance(u, dict):
            continue
        if u.get("email") != email:
            continue
        username = u.get("username")
        if not isinstance(username, str):
            continue
        return get_user_by_username(username)
    return None


def create_user(username: str, password: str, *, email: str | None = None, role: Role = "viewer") -> AuthUser:
    if get_user_by_username(username) is not None:
        raise ValueError("username already exists")
    if email and get_user_by_email(email) is not None:
        raise ValueError("email already exists")

    users = _load_all_users()
    users.append(
        {
            "username": username,
            "email": email,
            "role": role,
            "password_hash": password_to_hash(password),
            "is_active": True,
        }
    )
    _save_all_users(users)
    created = get_user_by_username(username)
    if created is None:
        raise RuntimeError("failed to create user")
    return created


def set_user_password(username: str, new_password: str) -> bool:
    users = _load_all_users()
    changed = False
    for u in users:
        if not isinstance(u, dict):
            continue
        if u.get("username") != username:
            continue
        u["password_hash"] = password_to_hash(new_password)
        changed = True
        break
    if changed:
        _save_all_users(users)
    return changed

