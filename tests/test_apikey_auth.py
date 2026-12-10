import pytest
from fastapi.testclient import TestClient

from py_apikey_auth import ApiKeyStore, create_app
from py_apikey_auth.cli import main


@pytest.fixture
def store():
    return ApiKeyStore()


def test_create_and_verify(store):
    created = store.create("svc", ("read", "write"), tenant="acme")
    record = store.verify(created.secret_key, ("read",))
    assert record is not None
    assert record.tenant == "acme"
    assert record.last_used_at is not None


def test_wrong_scope_and_tampered_key(store):
    created = store.create("svc", ("read",))
    assert store.verify(created.secret_key, ("admin",)) is None
    assert store.verify(created.secret_key + "x") is None


def test_revoke_and_expiry(store):
    created = store.create("svc", ("read",), expires_at=100)
    assert store.verify(created.secret_key, now=50) is not None
    assert store.verify(created.secret_key, now=101) is None
    live = store.create("live", ("read",))
    assert store.revoke(live.record.id)
    assert store.verify(live.secret_key) is None


def test_rotate_with_grace(store):
    old = store.create("svc", ("read",))
    new = store.rotate(old.record.id, grace_seconds=60, now=1000)
    assert store.verify(old.secret_key, now=1030) is not None
    assert store.verify(old.secret_key, now=1061) is None
    assert store.verify(new.secret_key, now=2000) is not None


def test_fastapi_auth(store):
    created = store.create("svc", ("read",), tenant="acme")
    app = create_app(store)
    with TestClient(app) as client:
        assert client.get("/protected").status_code == 401
        headers = {"Authorization": f"Bearer {created.secret_key}"}
        assert client.get("/protected", headers=headers).status_code == 200
        assert client.post("/protected", json={"x": 1}, headers=headers).status_code == 401


def test_cli_create_list_revoke(tmp_path, capsys):
    db = tmp_path / "keys.db"
    assert main(["create", "--name", "svc", "--scopes", "read,write", "--db", str(db)]) == 0
    assert '"key": "pk_' in capsys.readouterr().out
    assert main(["list", "--db", str(db)]) == 0
    assert "svc" in capsys.readouterr().out
    assert main(["revoke", "1", "--db", str(db)]) == 0
