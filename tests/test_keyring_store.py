import pytest
from core import keyring_store


class FakeLinuxSecretService:
    class SecretService:
        pass


class FakeInsecure:
    class PlaintextKeyring:
        pass


def test_rejects_unsupported_backend(monkeypatch):
    class BadBackend:
        pass
    class FakeModule:
        @staticmethod
        def get_keyring():
            return BadBackend()
    monkeypatch.setattr(keyring_store.platform, "system", lambda: "Linux")
    with pytest.raises(keyring_store.KeyringUnavailable):
        keyring_store._supported_backend(FakeModule)


def test_accepts_linux_secret_service(monkeypatch):
    class SecretService:
        pass
    SecretService.__module__ = "keyring.backends.SecretService"
    class FakeModule:
        @staticmethod
        def get_keyring():
            return SecretService()
    monkeypatch.setattr(keyring_store.platform, "system", lambda: "Linux")
    assert isinstance(keyring_store._supported_backend(FakeModule), SecretService)


def test_accepts_windows_vault(monkeypatch):
    class WinVaultKeyring:
        pass
    WinVaultKeyring.__module__ = "keyring.backends.Windows"
    class FakeModule:
        @staticmethod
        def get_keyring():
            return WinVaultKeyring()
    monkeypatch.setattr(keyring_store.platform, "system", lambda: "Windows")
    assert isinstance(keyring_store._supported_backend(FakeModule), WinVaultKeyring)


def test_accepts_macos_keychain(monkeypatch):
    class Keyring:
        pass
    Keyring.__module__ = "keyring.backends.macOS"
    class FakeModule:
        @staticmethod
        def get_keyring():
            return Keyring()
    monkeypatch.setattr(keyring_store.platform, "system", lambda: "Darwin")
    assert isinstance(keyring_store._supported_backend(FakeModule), Keyring)


class _Inner:
    pass


def test_accepts_chainer_of_secure_linux_backends(monkeypatch):
    class Keyring:
        pass
    Keyring.__module__ = "keyring.backends.libsecret"
    class SecretServiceKeyring:
        pass
    SecretServiceKeyring.__module__ = "keyring.backends.SecretService"
    class ChainerBackend:
        pass
    ChainerBackend.__module__ = "keyring.backends.chainer"
    ChainerBackend.__name__ = "ChainerBackend"
    chainer = ChainerBackend()
    chainer.backends = [Keyring(), SecretServiceKeyring()]
    class FakeModule:
        @staticmethod
        def get_keyring():
            return chainer
    monkeypatch.setattr(keyring_store.platform, "system", lambda: "Linux")
    assert keyring_store._supported_backend(FakeModule) is chainer


def test_rejects_chainer_containing_plaintext_backend(monkeypatch):
    class PlainKeyring:
        pass
    PlainKeyring.__module__ = "keyring.backends.plaintext"
    class ChainerBackend:
        pass
    ChainerBackend.__module__ = "keyring.backends.chainer"
    ChainerBackend.__name__ = "ChainerBackend"
    chainer = ChainerBackend()
    chainer.backends = [PlainKeyring()]
    class FakeModule:
        @staticmethod
        def get_keyring():
            return chainer
    monkeypatch.setattr(keyring_store.platform, "system", lambda: "Linux")
    with pytest.raises(keyring_store.KeyringUnavailable):
        keyring_store._supported_backend(FakeModule)
