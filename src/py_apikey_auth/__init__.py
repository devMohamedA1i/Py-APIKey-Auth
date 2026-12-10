"""Scoped API keys with hashed SQLite storage and FastAPI auth."""

from .app import api_key_dependency, create_app
from .store import ApiKeyRecord, ApiKeyStore, CreatedKey

__version__ = "0.1.0"
__all__ = ["ApiKeyRecord", "ApiKeyStore", "CreatedKey", "api_key_dependency", "create_app"]
