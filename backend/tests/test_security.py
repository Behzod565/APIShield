import pytest

from backend.app.core.security import hash_password, verify_password


def test_password_is_hashed():
    password = "Example-Secure-Password-2026"
    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed)


def test_wrong_password_is_rejected():
    hashed = hash_password("Example-Secure-Password-2026")

    assert not verify_password("Wrong-Password-2026", hashed)


def test_short_password_is_rejected():
    with pytest.raises(ValueError):
        hash_password("short")
