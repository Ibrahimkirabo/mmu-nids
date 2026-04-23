from __future__ import annotations

import os
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr

from ..core.auth_store import (
    AuthUser,
    create_user,
    ensure_default_users,
    get_user_by_email,
    get_user_by_username,
    set_user_password,
    verify_password,
)
from ..core.jwt_auth import create_access_token
from ..core.otp_service import OTP_TTL_MINUTES, create_otp, verify_otp
from ..core.security import get_current_user, require_roles, Role


auth_api = APIRouter(tags=["auth"])


class AuthMeResponse(BaseModel):
    username: str
    role: Role
    is_active: bool

class RegisterRequest(BaseModel):
    username: str
    password: str
    email: EmailStr

class ForgotPasswordRequest(BaseModel):
    username_or_email: str

class OTPVerifyRequest(BaseModel):
    email: str
    otp: str
    new_password: str


@auth_api.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()) -> dict[str, str]:
    user = get_user_by_username(form.username)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")

    if not verify_password(form.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")

    token = create_access_token(user)
    return {"access_token": token, "token_type": "bearer"}


@auth_api.post("/register")
def register(payload: RegisterRequest) -> dict[str, str]:
    username = payload.username.strip()
    email = payload.email.strip().lower()
    if len(username) < 3:
        raise HTTPException(status_code=400, detail="username must be at least 3 characters")
    if len(payload.password) < 8:
        raise HTTPException(status_code=400, detail="password must be at least 8 characters")
    if get_user_by_username(username) is not None:
        raise HTTPException(status_code=409, detail="username already exists")
    if get_user_by_email(email) is not None:
        raise HTTPException(status_code=409, detail="email already registered")
    create_user(username, payload.password, email=email, role="viewer")
    return {"message": "account created"}


@auth_api.post("/forgot-password/request")
def forgot_password_request(payload: ForgotPasswordRequest) -> dict[str, str | int | None]:
    """Send a 6-digit OTP to the user's registered email."""
    identifier = payload.username_or_email.strip()
    user = get_user_by_username(identifier) or get_user_by_email(identifier)

    generic: dict[str, str | int | None] = {
        "message": "If an account matches, an OTP has been sent to the registered email.",
        "expires_in_minutes": OTP_TTL_MINUTES,
    }

    if user is None or not user.email:
        return generic

    masked = create_otp(user.username, user.email)
    generic["message"] = f"A 6-digit code has been sent to {masked}. It expires in {OTP_TTL_MINUTES} minutes."
    generic["email_hint"] = masked
    return generic


@auth_api.post("/forgot-password/verify-otp")
def forgot_password_verify_otp(payload: OTPVerifyRequest) -> dict[str, str]:
    """Verify OTP code and set a new password in one step."""
    if len(payload.new_password) < 8:
        raise HTTPException(status_code=400, detail="new password must be at least 8 characters")

    username = verify_otp(payload.email.strip().lower(), payload.otp)
    if username is None:
        raise HTTPException(status_code=400, detail="invalid or expired OTP code")

    if not set_user_password(username, payload.new_password):
        raise HTTPException(status_code=404, detail="user not found")

    return {"message": "password reset successful"}


@auth_api.get("/me", response_model=AuthMeResponse)
def me(user: AuthUser = Depends(get_current_user)) -> AuthMeResponse:
    return AuthMeResponse(username=user.username, role=user.role, is_active=user.is_active)


@auth_api.post("/seed")
def seed_users(_: AuthUser = Depends(require_roles("admin"))) -> dict[str, str]:
    ensure_default_users()
    return {"message": "default users ensured"}
