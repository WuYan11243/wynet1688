"""CLI for cloakbrowser.

Usage:
    python -m cloakbrowser install      # Download binary with progress
    python -m cloakbrowser info         # Show binary version, path, platform
    python -m cloakbrowser update       # Check for and download newer binary
    python -m cloakbrowser clear-cache  # Remove cached binaries
    python -m cloakbrowser vault list   # List managed store credentials
"""

from __future__ import annotations

import argparse
import logging
import sys


def _setup_logging() -> None:
    """Route cloakbrowser logger to stderr with clean output."""

    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        stream=sys.stderr,
        force=True,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)


def cmd_install(args: argparse.Namespace) -> None:
    from .download import ensure_binary

    path = ensure_binary()
    print(path)


def cmd_info(args: argparse.Namespace) -> None:
    from .config import get_local_binary_override
    from .download import binary_info

    info = binary_info()
    override = get_local_binary_override()

    print(f"Version:   {info['version']}")
    print(f"Platform:  {info['platform']}")
    print(f"Binary:    {info['binary_path']}")
    print(f"Installed: {info['installed']}")
    print(f"Cache:     {info['cache_dir']}")
    if override:
        print(f"Override:  {override} (CLOAKBROWSER_BINARY_PATH)")


def cmd_update(args: argparse.Namespace) -> None:
    from .download import check_for_update

    logger = logging.getLogger("cloakbrowser")
    logger.info("Checking for updates...")
    new_version = check_for_update()
    if new_version:
        print(f"Updated to Chromium {new_version}")
    else:
        print("Already up to date.")


def cmd_clear_cache(args: argparse.Namespace) -> None:
    from .config import get_cache_dir
    from .download import clear_cache

    if not get_cache_dir().exists():
        print("No cache to clear.")
        return
    clear_cache()
    print("Cache cleared.")


def cmd_vault(args: argparse.Namespace) -> None:
    from .vault import PasswordVault, generate_vault_key, prompt_password

    if args.vault_command == "keygen":
        print(generate_vault_key())
        return

    vault = PasswordVault(args.vault_file)

    if args.vault_command == "list":
        rows = vault.list_entries()
        if not rows:
            print("Vault is empty.")
            return
        for row in rows:
            print(
                f"{row['store_id']}\t{row['platform']}\t{row['username']}\t"
                f"{row['login_url']}\t{row['updated_at']}"
            )
        return

    if args.vault_command == "set":
        if args.password_stdin:
            password = sys.stdin.read().rstrip("\r\n")
        else:
            password = prompt_password(confirm=True)
        entry = vault.set_entry(
            args.store_id,
            args.username,
            password,
            platform_name=args.platform,
            login_url=args.login_url or "",
            note=args.note or "",
        )
        print(f"Saved credential: {entry.store_id}")
        print(f"Vault: {vault.path}")
        return

    if args.vault_command == "get":
        entry = vault.get_entry(args.store_id)
        print(f"Store:     {entry.store_id}")
        print(f"Platform:  {entry.platform}")
        print(f"Username:  {entry.username}")
        print(f"Login URL: {entry.login_url}")
        print(f"Note:      {entry.note}")
        print(f"Updated:   {entry.updated_at}")
        if args.show_password:
            print(f"Password:  {entry.password}")
        else:
            print("Password:  ********")
        return

    if args.vault_command == "reveal":
        print(vault.get_entry(args.store_id).password)
        return

    if args.vault_command == "delete":
        if not args.yes:
            answer = input(f"Delete credential '{args.store_id}'? [y/N] ")
            if answer.lower() not in {"y", "yes"}:
                print("Cancelled.")
                return
        if vault.delete_entry(args.store_id):
            print(f"Deleted credential: {args.store_id}")
        else:
            print(f"Credential not found: {args.store_id}")
        return

    raise RuntimeError("Missing vault command.")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cloakbrowser",
        description="Manage CloakBrowser binaries and encrypted store credentials.",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("install", help="Download the Chromium binary")
    sub.add_parser("info", help="Show binary version, path, and platform")
    sub.add_parser("update", help="Check for and download a newer binary")
    sub.add_parser("clear-cache", help="Remove all cached binaries")

    vault_parser = sub.add_parser("vault", help="Manage encrypted store credentials")
    vault_parser.add_argument(
        "--vault-file",
        help="Path to the vault JSON file (defaults to the CloakBrowser cache)",
    )
    vault_sub = vault_parser.add_subparsers(dest="vault_command")

    vault_sub.add_parser("list", help="List stored credentials without passwords")

    vault_set = vault_sub.add_parser("set", help="Create or update a store credential")
    vault_set.add_argument("store_id", help="Store/profile id, e.g. dhgate-store-001")
    vault_set.add_argument("--username", required=True, help="Login username")
    vault_set.add_argument("--platform", default="dhgate", help="Platform name")
    vault_set.add_argument("--login-url", default="", help="Login URL")
    vault_set.add_argument("--note", default="", help="Internal note")
    vault_set.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin instead of prompting",
    )

    vault_get = vault_sub.add_parser("get", help="Show one credential with a masked password")
    vault_get.add_argument("store_id")
    vault_get.add_argument(
        "--show-password",
        action="store_true",
        help="Print the decrypted password",
    )

    vault_reveal = vault_sub.add_parser("reveal", help="Print only the decrypted password")
    vault_reveal.add_argument("store_id")

    vault_delete = vault_sub.add_parser("delete", help="Delete a stored credential")
    vault_delete.add_argument("store_id")
    vault_delete.add_argument("-y", "--yes", action="store_true", help="Do not prompt")

    vault_sub.add_parser("keygen", help="Generate a Fernet key for non-Windows use")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(2)

    _setup_logging()

    commands = {
        "install": cmd_install,
        "info": cmd_info,
        "update": cmd_update,
        "clear-cache": cmd_clear_cache,
        "vault": cmd_vault,
    }

    try:
        commands[args.command](args)
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
