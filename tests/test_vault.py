import base64
import json

import pytest

from cloakbrowser import vault
from cloakbrowser.vault import PasswordVault, VaultError


def fake_encrypt(secret: str) -> dict[str, str]:
    return {
        "provider": "test",
        "ciphertext": base64.b64encode(secret.encode("utf-8")).decode("ascii"),
    }


def fake_decrypt(payload: dict[str, str]) -> str:
    if payload["provider"] != "test":
        raise VaultError("unexpected provider")
    return base64.b64decode(payload["ciphertext"].encode("ascii")).decode("utf-8")


@pytest.fixture(autouse=True)
def _fake_crypto(monkeypatch):
    monkeypatch.setattr(vault, "_encrypt_secret", fake_encrypt)
    monkeypatch.setattr(vault, "_decrypt_secret", fake_decrypt)


def test_vault_set_get_and_list(tmp_path):
    path = tmp_path / "vault.json"
    v = PasswordVault(path)

    saved = v.set_entry(
        "dhgate-store-001",
        "seller@example.com",
        "Secret!123",
        login_url="https://seller.dhgate.com",
        note="main shop",
    )

    assert saved.store_id == "dhgate-store-001"
    assert saved.password == "Secret!123"
    assert v.get_entry("dhgate-store-001").username == "seller@example.com"
    assert v.get_entry("dhgate-store-001").password == "Secret!123"
    assert v.list_entries() == [
        {
            "store_id": "dhgate-store-001",
            "platform": "dhgate",
            "username": "seller@example.com",
            "login_url": "https://seller.dhgate.com",
            "note": "main shop",
            "updated_at": saved.updated_at,
        }
    ]


def test_vault_does_not_write_plaintext_password(tmp_path):
    path = tmp_path / "vault.json"
    PasswordVault(path).set_entry("store", "user", "Secret!123")

    raw = path.read_text(encoding="utf-8")
    assert "Secret!123" not in raw
    data = json.loads(raw)
    assert data["entries"]["store"]["password"]["provider"] == "test"


def test_vault_delete(tmp_path):
    path = tmp_path / "vault.json"
    v = PasswordVault(path)
    v.set_entry("store", "user", "Secret!123")

    assert v.delete_entry("store") is True
    assert v.delete_entry("store") is False
    with pytest.raises(VaultError, match="not found"):
        v.get_entry("store")
