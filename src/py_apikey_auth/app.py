"""FastAPI dependency and demo application for API-key auth."""

from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException, Request

from .store import ApiKeyStore


def _extract_key(request):
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return request.headers.get("x-api-key", "").strip()


def api_key_dependency(store, required_scopes=()):
    async def dependency(request: Request):
        record = store.verify(_extract_key(request), required_scopes=required_scopes)
        if record is None:
            raise HTTPException(
                status_code=401,
                detail="invalid or insufficient API key",
                headers={"WWW-Authenticate": "Bearer"},
            )
        request.state.api_key = record
        return record

    return dependency


def create_app(store=None):
    store = store or ApiKeyStore()
    app = FastAPI(title="py-apikey-auth demo", version="0.1.0")
    app.state.api_key_store = store
    read_auth = api_key_dependency(store, ("read",))
    write_auth = api_key_dependency(store, ("write",))

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/protected")
    async def protected(record=Depends(read_auth)):  # noqa: B008
        return {"name": record.name, "tenant": record.tenant, "scopes": list(record.scopes)}

    @app.post("/protected")
    async def create_protected(payload: dict, record=Depends(write_auth)):  # noqa: B008
        return {"created": payload, "tenant": record.tenant}

    return app
