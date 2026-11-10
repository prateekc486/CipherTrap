"""Cross-platform, fail-closed operating-system credential storage.

Supported native backends:
- Windows: Windows Credential Locker (keyring WinVaultKeyring)
- macOS: Apple Keychain (keyring macOS backend)
- Linux: Secret Service (GNOME Keyring/KWallet-compatible Secret Service)

The module rejects plaintext/fail backends instead of silently storing secrets
in an insecure location.
"""
from __future__ import annotations

import platform


class KeyringUnavailable(RuntimeError):
    """No supported secure OS credential backend is available."""


def _is_secure_linux_backend(backend) -> bool:
    name = type(backend).__name__
    module = type(backend).__module__.lower()
    return name == "SecretService" or "secretservice" in module or "libsecret" in module


def _supported_backend(keyring_module):
    backend = keyring_module.get_keyring()
    name = type(backend).__name__
    module = type(backend).__module__.lower()
    system = platform.system()

    if system == "Windows":
        supported = name == "WinVaultKeyring" or "windows" in module
    elif system == "Darwin":
        supported = name == "Keyring" and ("macos" in module or "keychain" in module)
    elif system == "Linux":
        inner = getattr(backend, "backends", None) if name == "ChainerBackend" else None
        if inner:
            # keyring wraps several backends; accept only if every one is a secure Secret Service backend
            supported = all(_is_secure_linux_backend(b) for b in inner)
        else:
            supported = _is_secure_linux_backend(backend)
    else:
        supported = False

    if not supported:
        raise KeyringUnavailable(
            f"Unsupported or insecure keyring backend: {module}.{name}. "
            "CipherTrap requires Windows Credential Locker, Apple Keychain, "
            "or Linux Secret Service. Configure your OS keyring and try again."
        )
    return backend


def get_keyring():
    try:
        import keyring
    except ImportError as exc:
        raise KeyringUnavailable(
            "The 'keyring' package is missing. Install dependencies with "
            "'python -m pip install -r requirements.txt'."
        ) from exc
    _supported_backend(keyring)
    return keyring


def set_password(service: str, username: str, password: str) -> None:
    if not password:
        raise ValueError("Password cannot be empty.")
    get_keyring().set_password(service, username, password)


def get_password(service: str, username: str) -> str | None:
    return get_keyring().get_password(service, username)


def delete_password(service: str, username: str) -> None:
    get_keyring().delete_password(service, username)
