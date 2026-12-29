"""DPAPI-backed credential vault for secure API key storage.

Binds credentials to the local Windows user account via Windows Credential
Manager. Replaces plaintext file-based key storage with OS-level encryption.
"""

import logging
import os
import re
from typing import Optional

import keyring

logger = logging.getLogger(__name__)

_SERVICE_NAME = "SuperDiagnosticTool"
_KEY_ALIAS = "gemini_api_key"
_ENV_ASSIGN_PREFIX_RE = re.compile(r"^(?:export\s+)?(?:GEMINI_API_KEY|GOOGLE_API_KEY)\s*=\s*", re.IGNORECASE)


class CredentialVault:
    """Manages API credentials through Windows DPAPI-backed storage.

    The Windows Credential Manager encrypts secrets at rest using the
    logged-in user's master key. Keys are invisible to other user
    accounts on the same machine.
    """

    @staticmethod
    def store(api_key: str) -> bool:
        """Persist an API key into the OS credential store.

        Args:
            api_key: The Gemini API key to store.

        Returns:
            True on success, False on backend failure.
        """
        try:
            keyring.set_password(_SERVICE_NAME, _KEY_ALIAS, api_key)
            return True
        except keyring.errors.KeyringError as exc:
            logger.warning("Credential store write failed: %s", exc)
            return False

    @staticmethod
    def retrieve() -> Optional[str]:
        """Retrieve the stored API key from the OS credential store.

        Returns:
            The API key string, or None if no key is stored.
        """
        try:
            return keyring.get_password(_SERVICE_NAME, _KEY_ALIAS)
        except keyring.errors.KeyringError as exc:
            logger.warning("Credential store read failed: %s", exc)
            return None

    @staticmethod
    def delete() -> bool:
        """Remove the stored API key from the OS credential store.

        Returns:
            True on success, False if the key did not exist or on error.
        """
        try:
            keyring.delete_password(_SERVICE_NAME, _KEY_ALIAS)
            return True
        except keyring.errors.PasswordDeleteError:
            return False
        except keyring.errors.KeyringError as exc:
            logger.warning("Credential store delete failed: %s", exc)
            return False

    @staticmethod
    def normalize_api_key(api_key: Optional[str]) -> str:
        """Strip whitespace, invisible characters, quotes, and env-var prefixes."""
        if not api_key:
            return ""
        cleaned = api_key.replace("\ufeff", "").replace("\u200b", "").strip()
        if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
            cleaned = cleaned[1:-1].strip()
        cleaned = _ENV_ASSIGN_PREFIX_RE.sub("", cleaned).strip()
        if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
            cleaned = cleaned[1:-1].strip()
        return cleaned

    @staticmethod
    def is_valid_api_key(api_key: Optional[str]) -> bool:
        """Check basic structural validity for a Gemini API key without prefix lock-in.

        Supports both Google AI Studio ``AQ.`` Auth Keys and legacy ``AIza`` keys.
        """
        clean_key = CredentialVault.normalize_api_key(api_key)
        return 20 <= len(clean_key) <= 512 and all(33 <= ord(ch) <= 126 for ch in clean_key)

    @staticmethod
    def migrate_from_file(key_file_path: str) -> bool:
        """One-time migration from legacy plaintext key file to DPAPI vault.

        Validates the legacy key before storing, refuses to overwrite an
        already-valid key in the OS credential store, and warns loudly if the
        plaintext legacy file cannot be removed after migration.

        Args:
            key_file_path: Absolute path to the legacy ``gemini.key`` file.

        Returns:
            True if migration succeeded, False otherwise.
        """
        if not os.path.isfile(key_file_path):
            return False

        existing = CredentialVault.retrieve()
        if CredentialVault.is_valid_api_key(existing):
            logger.warning(
                "Skipping legacy key migration because a valid key already exists in CredentialVault."
            )
            return False

        try:
            with open(key_file_path, "r", encoding="utf-8") as fh:
                legacy_key = CredentialVault.normalize_api_key(fh.read())
        except OSError as exc:
            logger.warning("Could not read legacy key file: %s", exc)
            return False

        if not CredentialVault.is_valid_api_key(legacy_key):
            logger.warning("Legacy key file contains an invalid API key; skipping migration.")
            return False

        if not CredentialVault.store(legacy_key):
            return False

        try:
            os.remove(key_file_path)
            logger.info("Legacy key file removed after migration.")
        except OSError as exc:
            logger.warning(
                "SECURITY WARNING: Could not remove plaintext legacy key file %s after migration: %s",
                key_file_path,
                exc,
            )

        return True
