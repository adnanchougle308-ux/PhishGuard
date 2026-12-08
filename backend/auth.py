"""Clerk JWT verification and server-side role resolution."""
import os
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.db import get_db
from backend.models import User

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    user: User
    clerk_user_id: str


def _role_for(clerk_id: str) -> str:
    admins = {part.strip() for part in os.getenv("ADMIN_CLERK_USER_IDS", "").split(",") if part.strip()}
    analysts = {part.strip() for part in os.getenv("ANALYST_CLERK_USER_IDS", "").split(",") if part.strip()}
    if clerk_id in admins:
        return "Admin"
    if clerk_id in analysts:
        return "Analyst"
    return "User"


def get_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> Principal:
    jwks_url = os.getenv("CLERK_JWKS_URL", "").strip()
    issuer = os.getenv("CLERK_ISSUER", "").strip().rstrip("/")
    if not jwks_url or not issuer:
        raise HTTPException(503, "Authentication is not configured.")
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, "A valid Clerk session is required.")
    try:
        signing_key = jwt.PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=300, timeout=5).get_signing_key_from_jwt(credentials.credentials)
        options = {"verify_aud": bool(os.getenv("CLERK_AUDIENCE", "").strip())}
        claims = jwt.decode(
            credentials.credentials,
            signing_key.key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=os.getenv("CLERK_AUDIENCE") or None,
            options=options,
            leeway=30,
        )
        clerk_id = claims.get("sub")
        if not isinstance(clerk_id, str) or not clerk_id.startswith("user_"):
            raise jwt.InvalidTokenError("Missing Clerk user subject")
    except Exception as exc:
        raise HTTPException(401, "The Clerk session token is invalid or expired.") from exc

    user = db.query(User).filter(User.clerk_user_id == clerk_id).one_or_none()
    if user is None:
        user = User(clerk_user_id=clerk_id, role=_role_for(clerk_id))
        db.add(user)
    else:
        # Role grants are derived only from server configuration, never JWT metadata.
        configured = _role_for(clerk_id)
        if configured != "User" and configured != user.role:
            user.role = configured
        elif user.role != "User" and configured == "User":
            user.role = "User"
    db.commit()
    db.refresh(user)
    return Principal(user=user, clerk_user_id=clerk_id)


def require_analyst(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.user.role not in {"Analyst", "Admin"}:
        raise HTTPException(403, "Analyst access is required.")
    return principal


def require_admin(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.user.role != "Admin":
        raise HTTPException(403, "Administrator access is required.")
    return principal
