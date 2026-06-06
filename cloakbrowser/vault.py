"""Local encrypted password vault for managed browser profiles.

The default provider on Windows is DPAPI, so secrets are bound to the current
Windows user account. On other platforms, set ``CLOAKBROWSER_VAULT_KEY`` to a
Fernet key and install ``cloakbrowser[vault]``.
"""

from __future__ import annotations

import base64
import ctypes
import getpass
import json
import os
import platform
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import get_cache_dir


VAULT_VERSION = 1
DEFAULT_PLATFORM = "dhgate"
VAULT_KEY_ENV = "CLOAKBROWSER_VAULT_KEY"
VAULT_FILE_ENV = "CLOAKBROWSER_VAULT_FILE"


class VaultError(RuntimeError):
    """Raised when the password vault cannot read, write, or decrypt data."""


@dataclass(frozen=True)
class VaultEntry:
    """A decrypted credential entry."""

    store_id: str
    username: str
    password: str
    platform: str = DEFAULT_PLATFORM
    login_url: str = ""
    note: str = ""
    created_at: str = ""
    updated_at: str = ""


def default_vault_path() -> Path:
    """Return the default local vault path."""

    override = os.environ.get(VAULT_FILE_ENV)
    if override:
        return Path(override).expanduser()
    return get_cache_dir() / "password-vault.json"


def utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def generate_vault_key() -> str:
    """Generate a Fernet-compatible key for non-Windows vault encryption."""

    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


class PasswordVault:
    """Encrypted credential storage keyed by a store/profile id."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path).expanduser() if path else default_vault_path()

    def list_entries(self) -> list[dict[str, str]]:
        """Return entries without decrypted passwords."""

        data = self._read()
        rows = []
        for store_id, raw in sorted(data["entries"].items()):
            rows.append(
                {
                    "store_id": store_id,
                    "platform": raw.get("platform", DEFAULT_PLATFORM),
                    "username": raw.get("username", ""),
                    "login_url": raw.get("login_url", ""),
                    "note": raw.get("note", ""),
                    "updated_at": raw.get("updated_at", ""),
                }
            )
        return rows

    def set_entry(
        self,
        store_id: str,
        username: str,
        password: str,
        *,
        platform_name: str = DEFAULT_PLATFORM,
        login_url: str = "",
        note: str = "",
    ) -> VaultEntry:
        """Create or replace a store credential."""

        store_id = _normalize_store_id(store_id)
        if not username:
            raise VaultError("Username is required.")
        if password == "":
            raise VaultError("Password cannot be empty.")

        data = self._read()
        existing = data["entries"].get(store_id, {})
        now = utc_now()
        raw = {
            "platform": platform_name or DEFAULT_PLATFORM,
            "username": username,
            "password": _encrypt_secret(password),
            "login_url": login_url,
            "note": note,
            "created_at": existing.get("created_at", now),
            "updated_at": now,
        }
        data["entries"][store_id] = raw
        self._write(data)
        return self.get_entry(store_id)

    def get_entry(self, store_id: str) -> VaultEntry:
        """Return one decrypted store credential."""

        store_id = _normalize_store_id(store_id)
        data = self._read()
        raw = data["entries"].get(store_id)
        if raw is None:
            raise VaultError(f"Vault entry not found: {store_id}")

        return VaultEntry(
            store_id=store_id,
            platform=raw.get("platform", DEFAULT_PLATFORM),
            username=raw.get("username", ""),
            password=_decrypt_secret(raw["password"]),
            login_url=raw.get("login_url", ""),
            note=raw.get("note", ""),
            created_at=raw.get("created_at", ""),
            updated_at=raw.get("updated_at", ""),
        )

    def delete_entry(self, store_id: str) -> bool:
        """Delete an entry. Returns True if an entry was removed."""

        store_id = _normalize_store_id(store_id)
        data = self._read()
        if store_id not in data["entries"]:
            return False
        del data["entries"][store_id]
        self._write(data)
        return True

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": VAULT_VERSION, "entries": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise VaultError(f"Vault file is not valid JSON: {self.path}") from exc

        if data.get("version") != VAULT_VERSION:
            raise VaultError(f"Unsupported vault version: {data.get('version')}")
        entries = data.get("entries")
        if not isinstance(entries, dict):
            raise VaultError("Vault file is missing entries.")
        return data

    def _write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(tmp, self.path)


def prompt_password(confirm: bool = True) -> str:
    """Prompt for a password without echoing it."""

    password = getpass.getpass("Password: ")
    if confirm:
        repeated = getpass.getpass("Confirm password: ")
        if password != repeated:
            raise VaultError("Passwords do not match.")
    return password


def _normalize_store_id(store_id: str) -> str:
    value = store_id.strip()
    if not value:
        raise VaultError("Store id is required.")
    return value


def _encrypt_secret(secret: str) -> dict[str, str]:
    data = secret.encode("utf-8")
    if _has_fernet_key():
        return {
            "provider": "fernet",
            "ciphertext": _fernet_encrypt(data),
        }
    if platform.system() == "Windows":
        return {
            "provider": "windows-dpapi",
            "ciphertext": base64.b64encode(_dpapi_protect(data)).decode("ascii"),
        }
    raise VaultError(
        "No vault encryption provider available. On Windows, DPAPI is used "
        f"automatically. On other platforms, install cloakbrowser[vault] and set {VAULT_KEY_ENV}."
    )


def _decrypt_secret(payload: dict[str, str]) -> str:
    provider = payload.get("provider")
    ciphertext = payload.get("ciphertext")
    if not provider or not ciphertext:
        raise VaultError("Vault entry is missing encryption metadata.")

    if provider == "fernet":
        data = _fernet_decrypt(ciphertext)
    elif provider == "windows-dpapi":
        if platform.system() != "Windows":
            raise VaultError("This entry was encrypted with Windows DPAPI.")
        data = _dpapi_unprotect(base64.b64decode(ciphertext.encode("ascii")))
    else:
        raise VaultError(f"Unsupported vault encryption provider: {provider}")
    return data.decode("utf-8")


def _has_fernet_key() -> bool:
    return bool(os.environ.get(VAULT_KEY_ENV))


def _fernet_encrypt(data: bytes) -> str:
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise VaultError("Fernet vault encryption requires: pip install cloakbrowser[vault]") from exc

    return Fernet(_get_fernet_key()).encrypt(data).decode("ascii")


def _fernet_decrypt(ciphertext: str) -> bytes:
    try:
        from cryptography.fernet import Fernet, InvalidToken
    except ImportError as exc:
        raise VaultError("Fernet vault decryption requires: pip install cloakbrowser[vault]") from exc

    try:
        return Fernet(_get_fernet_key()).decrypt(ciphertext.encode("ascii"))
    except InvalidToken as exc:
        raise VaultError("Vault key cannot decrypt this entry.") from exc


def _get_fernet_key() -> bytes:
    key = os.environ.get(VAULT_KEY_ENV)
    if not key:
        raise VaultError(f"{VAULT_KEY_ENV} is not set.")
    return key.encode("ascii")


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _dpapi_protect(data: bytes) -> bytes:
    if platform.system() != "Windows":
        raise VaultError("Windows DPAPI is only available on Windows.")

    in_buffer = ctypes.create_string_buffer(data)
    in_blob = _DataBlob(
        len(data),
        ctypes.cast(in_buffer, ctypes.POINTER(ctypes.c_ubyte)),
    )
    out_blob = _DataBlob()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "CloakBrowser password vault",
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError("Windows DPAPI encryption failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    if platform.system() != "Windows":
        raise VaultError("Windows DPAPI is only available on Windows.")

    in_buffer = ctypes.create_string_buffer(data)
    in_blob = _DataBlob(
        len(data),
        ctypes.cast(in_buffer, ctypes.POINTER(ctypes.c_ubyte)),
    )
    out_blob = _DataBlob()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError("Windows DPAPI decryption failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)
