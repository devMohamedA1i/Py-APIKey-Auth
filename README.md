# py-apikey-auth

Scoped API-key generator with prefix-hashed SQLite storage, expiry, rotation, and a FastAPI auth dependency.

Built in Python for FastAPI and modern backend engineering—production-ready, async-friendly, and tested offline without external services.

## Problem

API keys stored in plaintext become liabilities after a database leak. This starter stores only a salted hash, scopes each key, supports expiry and rotation, and wires verification into FastAPI.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Create a key (printed once):

```bash
ai-apikey-auth create --name billing-service --tenant acme --scopes read,write --db api_keys.db
```

3. Run the demo API and call it with the printed key:

```bash
ai-apikey-auth serve --db api_keys.db --port 8080
curl -s localhost:8080/protected -H 'Authorization: Bearer pk_...'
```

## Architecture

Keys have a short lookup prefix and a long random secret. SQLite stores the prefix, a per-key salt, and the secret hash, never the secret itself. Verification checks revocation, expiry, hash equality, and required scopes, then updates `last_used_at`. Rotation creates a replacement key and either revokes the old key immediately or lets it expire after a grace window.

## Usage

```python
from py_apikey_auth import ApiKeyStore, api_key_dependency
from fastapi import FastAPI, Depends

store = ApiKeyStore("api_keys.db")
created = store.create("billing", scopes=("read",), tenant="acme")
print(created.secret_key)  # store this in the client secret manager
```

CLI commands: `create`, `list`, `revoke ID`, `rotate ID [--grace-seconds N]`, and `serve [--host HOST] [--port PORT]`. Every command accepts `--db PATH`; create also accepts `--name`, `--tenant`, and `--scopes`.

## License

Apache-2.0. See [LICENSE](LICENSE).
