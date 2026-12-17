"""Canonical leaf exception hierarchy for connpy (zero package imports)."""


class ConnpyError(Exception):
    """Base exception for all connpy services."""


class NodeNotFoundError(ConnpyError):
    """Raised when a connection or folder is not found."""


class NodeAlreadyExistsError(ConnpyError):
    """Raised when a node or folder already exists."""


class ProfileNotFoundError(ConnpyError):
    """Raised when a profile is not found."""


class ProfileAlreadyExistsError(ConnpyError):
    """Raised when a profile with the same name already exists."""


class ExecutionError(ConnpyError):
    """Raised when an execution fails or returns error."""


class InvalidConfigurationError(ConnpyError):
    """Raised when data or configuration input is invalid."""


class ReservedNameError(ConnpyError):
    """Raised when a node name conflicts with a reserved command."""


class SecretStoreError(ConnpyError):
    """Base exception for enc:v2 envelope encryption and keybag operations."""

    error_code: str = "SECRET_STORE_ERROR"


class VaultLockBusyError(SecretStoreError):
    """Raised when the per-vault file lock cannot be acquired within the bounded timeout."""

    error_code: str = "VAULT_LOCK_BUSY"


class KeybagLockedError(SecretStoreError):
    """Raised when an enc:v2 operation requires an unlocked vault DEK."""

    error_code: str = "VAULT_LOCKED"


VaultLockedError = KeybagLockedError


class KeybagIntegrityError(SecretStoreError):
    """Raised when keybag.json, .vault.keyset, or vault state fails integrity verification."""

    error_code: str = "KEYBAG_INTEGRITY_ERROR"


class KeybagSecurityFloorError(SecretStoreError):
    """Raised when vault version downgrade or insufficient security floor is detected."""

    error_code: str = "KEYBAG_SECURITY_FLOOR"


class SecretStoreDependencyError(SecretStoreError):
    """Raised when a required cryptographic backend (e.g. Argon2id) is unavailable."""

    error_code: str = "SECRET_STORE_DEPENDENCY"


class AADOwnerMismatchError(SecretStoreError):
    """Raised when enc:v2 AEAD decryption/verification fails for the bound owner/field AAD."""

    error_code: str = "AAD_OWNER_MISMATCH"


class SecretKeyMismatchError(SecretStoreError):
    """Raised when an enc:v2 envelope key ID does not match any key in the active keybag."""

    error_code: str = "SECRET_KEY_MISMATCH"


class PlaintextSecretRejectedError(SecretStoreError):
    """Raised when unencrypted plaintext secret material is rejected under enc:v2 policy."""

    error_code: str = "PLAINTEXT_SECRET_REJECTED"


class LegacyCiphertextRejectedError(SecretStoreError):
    """Raised when legacy RSA b'...' ciphertext is rejected under enc:v2 enforcement."""

    error_code: str = "LEGACY_CIPHERTEXT_REJECTED"


class SecretFormatSkewError(SecretStoreError):
    """Raised when client and server disagree on v1/v2 secret format capabilities."""

    error_code: str = "SECRET_FORMAT_SKEW"


class ActiveKeyMismatchError(SecretStoreError):
    """Raised when an enc:v2 token does not match the active key rotation key ID."""

    error_code: str = "ACTIVE_KEY_MISMATCH"


class UnsupportedKeySlotError(SecretStoreError):
    """Raised when a keybag slot algorithm or version is unsupported."""

    error_code: str = "UNSUPPORTED_KEY_SLOT"


__all__ = [
    "AADOwnerMismatchError",
    "ActiveKeyMismatchError",
    "ConnpyError",
    "ExecutionError",
    "InvalidConfigurationError",
    "KeybagIntegrityError",
    "KeybagLockedError",
    "KeybagSecurityFloorError",
    "LegacyCiphertextRejectedError",
    "NodeAlreadyExistsError",
    "NodeNotFoundError",
    "PlaintextSecretRejectedError",
    "ProfileAlreadyExistsError",
    "ProfileNotFoundError",
    "ReservedNameError",
    "SecretFormatSkewError",
    "SecretKeyMismatchError",
    "SecretStoreDependencyError",
    "SecretStoreError",
    "UnsupportedKeySlotError",
    "VaultLockBusyError",
    "VaultLockedError",
]
