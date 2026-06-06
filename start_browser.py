"""Start a visible, persistent CloakBrowser store session.

Each store can have its own JSON config at ``stores/<store_id>.json``.

Example:
    python start_browser.py letter_bags

The profile directory keeps cookies, localStorage, and cache. If the stored
session is still valid, the browser opens directly into the logged-in state.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cloakbrowser import launch_persistent_context
from cloakbrowser.vault import PasswordVault, VaultError


DEFAULT_LOCAL_CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
DEFAULT_STORE_ID = "letter_bags"
DEFAULT_START_URL = "https://seller.dhgate.com/mydh/index.do#hp-head-3"
BASE_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class StoreConfig:
    store_id: str
    start_url: str
    profile_dir: Path
    username: str = ""
    password: str = ""
    vault_entry: str = ""
    autofill: bool = True
    auto_submit: bool = False


def load_store_config(store_id: str) -> StoreConfig:
    """Load one store config from the project stores directory."""

    config_path = BASE_DIR / "stores" / f"{store_id}.json"
    raw: dict[str, Any] = {}
    if config_path.exists():
        raw = json.loads(config_path.read_text(encoding="utf-8"))

    configured_store_id = str(raw.get("store_id") or store_id)
    start_url = str(raw.get("start_url") or DEFAULT_START_URL)
    profile_dir = Path(str(raw.get("profile_dir") or Path("profiles") / configured_store_id))
    if not profile_dir.is_absolute():
        profile_dir = BASE_DIR / profile_dir

    return StoreConfig(
        store_id=configured_store_id,
        start_url=start_url,
        profile_dir=profile_dir,
        username=str(raw.get("username") or ""),
        password=str(raw.get("password") or ""),
        vault_entry=str(raw.get("vault_entry") or configured_store_id),
        autofill=bool(raw.get("autofill", True)),
        auto_submit=bool(raw.get("auto_submit", False)),
    )


def get_store_credentials(config: StoreConfig) -> tuple[str, str] | None:
    """Read credentials from config first, then from the encrypted vault."""

    if config.username and config.password:
        return config.username, config.password

    try:
        entry = PasswordVault().get_entry(config.vault_entry)
    except VaultError:
        return None

    username = config.username or entry.username
    password = config.password or entry.password
    if username and password:
        return username, password
    return None


def deep_update(target: dict[str, Any], updates: dict[str, Any]) -> None:
    """Recursively merge updates into a nested dictionary."""

    for key, value in updates.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            deep_update(target[key], value)
        else:
            target[key] = value


def disable_chrome_password_manager(profile_dir: Path) -> None:
    """Disable Chrome's native save-password prompt for this profile."""

    preferences_path = profile_dir / "Default" / "Preferences"
    preferences_path.parent.mkdir(parents=True, exist_ok=True)
    preferences: dict[str, Any] = {}
    if preferences_path.exists():
        try:
            preferences = json.loads(preferences_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            preferences = {}

    deep_update(
        preferences,
        {
            "credentials_enable_service": False,
            "credentials_enable_autosignin": False,
            "profile": {
                "password_manager_enabled": False,
            },
            "autofill": {
                "profile_enabled": False,
                "credit_card_enabled": False,
            },
        },
    )
    preferences_path.write_text(
        json.dumps(preferences, indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )


def find_visible(page, selectors: list[str], timeout: int = 15000):
    """Return the first visible locator from a list of selectors."""

    deadline = time.time() + timeout / 1000
    last_error: Exception | None = None
    while time.time() < deadline:
        for selector in selectors:
            locator = page.locator(selector).first
            try:
                if locator.count() and locator.is_visible(timeout=500):
                    return locator
            except Exception as exc:
                last_error = exc
        time.sleep(0.3)
    if last_error:
        raise last_error
    raise RuntimeError(f"No visible element matched: {selectors}")


def autofill_login(page, config: StoreConfig) -> None:
    """Fill a login form from store config or the encrypted vault."""

    env_autofill = os.environ.get("CLOAKBROWSER_AUTOFILL")
    if env_autofill and env_autofill.lower() in {"0", "false", "no"}:
        return
    if not config.autofill:
        return

    credentials = get_store_credentials(config)
    if not credentials:
        print(f"AUTOFILL skipped: no credentials for {config.store_id}", flush=True)
        return

    username_value, password_value = credentials
    try:
        username = find_visible(
            page,
            [
                "input[name='username']",
                "input[name='userName']",
                "input[name='loginName']",
                "input[id*='user' i]",
                "input[name*='user' i]",
                "input[type='text']",
            ],
        )
        password = find_visible(
            page,
            [
                "input[type='password']",
                "input[name*='pass' i]",
                "input[id*='pass' i]",
            ],
        )
        username.fill(username_value)
        password.fill(password_value)
        print(f"AUTOFILL filled credentials for {config.store_id}", flush=True)

        if config.auto_submit:
            button = find_visible(
                page,
                [
                    "button[type='submit']",
                    "input[type='submit']",
                    "button:has-text('登录')",
                    "a:has-text('登录')",
                    "text=登录",
                ],
                timeout=5000,
            )
            button.click()
            print("AUTOFILL submitted login form", flush=True)
    except Exception as exc:
        print(f"AUTOFILL skipped: login form not visible ({exc})", flush=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Start a CloakBrowser store profile.")
    parser.add_argument(
        "store_id",
        nargs="?",
        default=os.environ.get("CLOAKBROWSER_STORE_ID", DEFAULT_STORE_ID),
        help="Store id / config name, e.g. letter_bags",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    config = load_store_config(args.store_id)

    if not os.environ.get("CLOAKBROWSER_BINARY_PATH") and os.path.exists(DEFAULT_LOCAL_CHROME):
        os.environ["CLOAKBROWSER_BINARY_PATH"] = DEFAULT_LOCAL_CHROME

    config.profile_dir.mkdir(parents=True, exist_ok=True)
    disable_chrome_password_manager(config.profile_dir)
    context = launch_persistent_context(str(config.profile_dir), headless=False)
    page = context.pages[0] if context.pages else context.new_page()
    page.goto(config.start_url)
    for other_page in list(context.pages):
        if other_page != page and other_page.url == "about:blank":
            other_page.close()
    autofill_login(page, config)

    print(f"RUNNING store={config.store_id}", flush=True)
    print(f"RUNNING url={page.url}", flush=True)
    print(f"PROFILE dir={config.profile_dir.resolve()}", flush=True)

    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        context.close()


if __name__ == "__main__":
    main()
