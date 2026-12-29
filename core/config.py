"""
Runtime settings for CipherTrap.

Nothing secret is stored in the code. The vault password is loaded from the
OS keyring when available, then from CIPHERTRAP_VAULT_PASSWORD for automation,
or prompted for when running in a terminal.
"""

from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

VAULT_DIR = Path(os.environ.get("CIPHERTRAP_VAULT_DIR", PROJECT_ROOT / "vault"))
# Optional second copy on a removable drive or mounted network/offline disk.
EXTERNAL_VAULT_DIR = Path(os.environ["CIPHERTRAP_EXTERNAL_VAULT_DIR"]).expanduser() if os.environ.get("CIPHERTRAP_EXTERNAL_VAULT_DIR") else None
LOG_DIR = Path(os.environ.get("CIPHERTRAP_LOG_DIR", PROJECT_ROOT / "logs"))
BACKUP_INTERVAL_SECONDS = int(os.environ.get("CIPHERTRAP_BACKUP_INTERVAL", "300"))
MAX_SNAPSHOTS = int(os.environ.get("CIPHERTRAP_MAX_SNAPSHOTS", "10"))

PASSWORD_ENV_VAR = "CIPHERTRAP_VAULT_PASSWORD"


KEYRING_SERVICE = "CipherTrap"
KEYRING_USERNAME = "vault-password"


def get_vault_password() -> str:
    """Load password from env, OS keyring, or a hidden terminal prompt.

    Existing snapshots remain compatible: this returns the same password;
    the AES-GCM/Argon2id file format is deliberately unchanged.
    """
    # Environment override is retained for automation/legacy compatibility.
    # Prefer the OS keyring for interactive desktop use.
    try:
        from core.keyring_store import get_password
        password = get_password(KEYRING_SERVICE, KEYRING_USERNAME)
        if password:
            return password
    except Exception:
        # Headless sessions may lack an unlocked native keyring. The caller
        # can still use an explicit environment variable or hidden prompt.
        pass

    password = os.environ.get(PASSWORD_ENV_VAR)
    if password:
        return password

    if not sys.stdin.isatty():
        raise SystemExit(
            f"No password found in the OS keyring. Run 'python manage_vault_key.py set' "
            f"in a desktop terminal, or set {PASSWORD_ENV_VAR} for this session."
        )

    password = getpass.getpass("Vault password: ")
    if not password:
        raise SystemExit("Password cannot be empty.")
    return password
