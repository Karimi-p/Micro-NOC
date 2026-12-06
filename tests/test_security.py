from __future__ import annotations

import pytest

from micro_noc.security import (
    SecretBox,
    generate_api_token,
    hash_password,
    hash_token,
    verify_password,
)


def test_password_roundtrip() -> None:
    h = hash_password("correct horse battery")
    assert h.startswith("$argon2")
    assert verify_password(h, "correct horse battery")
    assert not verify_password(h, "wrong")
    assert not verify_password("not-a-hash", "x")


def test_api_token_only_hash_is_kept() -> None:
    token, prefix, digest = generate_api_token()
    assert token.startswith("mnoc_")
    assert token.startswith(prefix)
    assert digest == hash_token(token)
    assert token not in digest


def test_secret_box_encrypts_and_rotates() -> None:
    old, new = SecretBox.generate_key(), SecretBox.generate_key()
    ct = SecretBox([old]).encrypt("router-pass")
    assert "router-pass" not in ct
    both = SecretBox([new, old])
    assert both.decrypt(ct) == "router-pass"
    rotated = both.rotate(ct)
    assert SecretBox([new]).decrypt(rotated) == "router-pass"
    with pytest.raises(ValueError, match="wrong or missing"):
        SecretBox([new]).decrypt(ct)


def test_secret_box_requires_a_key() -> None:
    with pytest.raises(ValueError, match="ENCRYPTION_KEYS"):
        SecretBox([])
