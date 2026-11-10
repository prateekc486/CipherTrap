"""Manage CipherTrap's OS-keyring credential and offline recovery code.

Commands:
  set            Save an existing vault password in the OS keyring.
  recovery-setup Create an encrypted recovery envelope and show its code once.
  recover        Use the recovery code to restore the password into the OS keyring.
  delete         Remove only the OS-keyring entry (snapshots/envelope remain).
"""
from __future__ import annotations

import base64
import getpass
import json
import os
import secrets
import sys
from pathlib import Path

from core.config import KEYRING_SERVICE, KEYRING_USERNAME, VAULT_DIR
from core.crypto_utils import derive_key
from core.keyring_store import delete_password, get_password, set_password
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENVELOPE = VAULT_DIR / "recovery-credential.json"


def _store(password: str) -> None:
    set_password(KEYRING_SERVICE, KEYRING_USERNAME, password)


def _read_existing_password() -> str:
    stored = get_password(KEYRING_SERVICE, KEYRING_USERNAME)
    if stored:
        return stored
    return getpass.getpass("Current vault password: ")


def setup_recovery() -> int:
    password = _read_existing_password()
    if not password:
        print("No password supplied; nothing changed.")
        return 2
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    recovery_code = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    wrapping_key = derive_key(recovery_code, salt)
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, password.encode("utf-8"), b"CipherTrap recovery v1")
    payload = {
        "version": 1,
        "kdf": "Argon2id",
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    temp = ENVELOPE.with_suffix(".tmp")
    temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    temp.replace(ENVELOPE)
    try:
        os.chmod(ENVELOPE, 0o600)
    except OSError:
        pass
    print("RECOVERY CODE — copy it now into a password manager or print it and store it offline:")
    print(recovery_code)
    print("This code is shown only once. CipherTrap does not save the code in plaintext.")
    print(f"Encrypted recovery envelope: {ENVELOPE}")
    return 0


def recover_to_keyring() -> int:
    if not ENVELOPE.is_file():
        print(f"Recovery envelope not found: {ENVELOPE}")
        return 2
    code = getpass.getpass("Recovery code: ").strip()
    try:
        data = json.loads(ENVELOPE.read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise ValueError("Unsupported recovery envelope version")
        salt = base64.b64decode(data["salt"], validate=True)
        nonce = base64.b64decode(data["nonce"], validate=True)
        ciphertext = base64.b64decode(data["ciphertext"], validate=True)
        wrapping_key = derive_key(code, salt)
        password = AESGCM(wrapping_key).decrypt(nonce, ciphertext, b"CipherTrap recovery v1").decode("utf-8")
        _store(password)
    except Exception:
        print("Recovery failed. The code may be incorrect or the envelope may be damaged.")
        return 3
    print("Vault credential restored to the operating-system keyring.")
    print("The recovery code is not retained by CipherTrap. Store it securely again if needed.")
    return 0


def main() -> int:
    action = sys.argv[1].lower() if len(sys.argv) > 1 else "help"
    if action == "set":
        first = getpass.getpass("Vault password: ")
        second = getpass.getpass("Confirm vault password: ")
        if not first or first != second:
            print("Passwords were empty or did not match. No change made.")
            return 2
        try:
            _store(first)
            print("Vault password saved to the operating-system keyring.")
            return 0
        except Exception as exc:
            print(f"Could not save to OS keyring: {exc}")
            return 3
    if action == "recovery-setup":
        try:
            return setup_recovery()
        except Exception as exc:
            print(f"Could not create recovery credential: {exc}")
            return 3
    if action == "recover":
        try:
            return recover_to_keyring()
        except Exception as exc:
            print(f"Recovery could not complete: {exc}")
            return 3
    if action == "check":
        try:
            import keyring
            from core.keyring_store import _supported_backend
            backend = _supported_backend(keyring)
            print(f"Secure OS keyring available: {type(backend).__name__}")
            return 0
        except Exception as exc:
            print(f"Secure OS keyring unavailable: {exc}")
            return 3
    if action == "delete":
        try:
            delete_password(KEYRING_SERVICE, KEYRING_USERNAME)
            print("Keyring entry deleted. Snapshots and recovery envelope are unchanged.")
            return 0
        except Exception:
            print("No stored CipherTrap password was found, or the keyring was unavailable.")
            return 0
    print("Usage: python manage_vault_key.py [set|recovery-setup|recover|delete|check]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
