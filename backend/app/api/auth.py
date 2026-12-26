from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.security import hash_password, verify_password, create_access_token
from backend.app.models import User, Organization, Membership
from backend.app.schemas.auth import (
    RegisterRequest,
    LoginRequest,
    TokenResponse,
    UserResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(data: RegisterRequest, db: Session = Depends(get_db)):
    existing_user = db.scalar(
        select(User).where(User.email == data.email)
    )
    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email already registered",
        )

    existing_org = db.scalar(
        select(Organization).where(
            Organization.slug == data.organization_slug
        )
    )
    if existing_org:
        raise HTTPException(
            status_code=409,
            detail="Organization slug already taken",
        )

    user = User(
        email=data.email,
        password_hash=hash_password(data.password),
    )
    organization = Organization(
        name=data.organization_name,
        slug=data.organization_slug,
    )

    try:
        db.add_all([user, organization])
        db.flush()

        db.add(
            Membership(
                user_id=user.id,
                organization_id=organization.id,
                role="owner",
            )
        )
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Email or organization slug already registered",
        )

    return user


@router.post("/login", response_model=TokenResponse)
def login(data: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(
        select(User).where(User.email == data.email)
    )

    if user is None or not verify_password(
        data.password,
        user.password_hash,
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(str(user.id))

    return TokenResponse(access_token=token)
