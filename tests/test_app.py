import base64
import json
import os
import tempfile
import uuid

import pytest
from fastapi.testclient import TestClient

from app.api import create_app
from app.crypto import EnvelopeCipher, parse_master_key
from app.storage import GCSStorage, LocalStorage
from app.uploads import MAX_UPLOAD_BYTES

KEY = os.urandom(32)


@pytest.fixture(params=["local", "gcs"])
def storage(request, tmp_path):
    if request.param == "local":
        return LocalStorage(tmp_path / "encrypted_store")
    if not os.environ.get("STORAGE_EMULATOR_HOST"):
        pytest.skip("set STORAGE_EMULATOR_HOST to test against a GCS emulator")
    from google.cloud import storage as gcs

    name = f"test-{uuid.uuid4().hex}"
    gcs.Client().create_bucket(name)
    return GCSStorage(name)


@pytest.fixture
def local(tmp_path):
    return LocalStorage(tmp_path / "encrypted_store")


def client_for(storage, key=KEY):
    return TestClient(create_app(EnvelopeCipher(key), storage))


def upload(client, data, name="report.txt"):
    response = client.post("/upload", files={"file": (name, data)})
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.parametrize("size", [0, 1, 5 * 1024 * 1024])
def test_round_trip(storage, size):
    client, data = client_for(storage), os.urandom(size)
    result = upload(client, data, "résumé 2026.pdf")
    assert result["size"] == size and result["encrypt_ms"] > 0
    response = client.get(f"/download/{result['file_id']}")
    assert response.status_code == 200 and response.content == data
    assert float(response.headers["X-Decrypt-Ms"]) > 0
    assert "r%C3%A9sum%C3%A9%202026.pdf" in response.headers["Content-Disposition"]
    (entry,) = client.get("/files").json()
    assert (entry["name"], entry["size"], entry["tampered"]) == ("résumé 2026.pdf", size, False)


def test_files_are_listed_newest_first(storage):
    client = client_for(storage)
    for name in ("first", "second"):
        upload(client, b"x", name)
    assert [f["name"] for f in client.get("/files").json()] == ["second", "first"]


def test_missing_file(storage):
    assert client_for(storage).get(f"/download/{'0' * 32}").status_code == 404


def test_only_ciphertext_is_stored(local):
    upload(client_for(local), b"TOPSECRET" * 1000, "salaries.csv")
    stored = list(local.folder.iterdir())
    assert len(stored) == 2
    for path in stored:
        assert b"TOPSECRET" not in path.read_bytes()
        assert b"salaries" not in path.read_bytes()


def test_upload_never_spills_to_a_temporary_file(local, monkeypatch):
    def rollover(self):
        raise AssertionError("plaintext was about to be written to disk")

    monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", rollover)
    upload(client_for(local), os.urandom(5 * 1024 * 1024))


def test_key_iv_and_tag_sizes_and_uniqueness(local):
    client = client_for(local)
    records = [local.load_metadata(upload(client, b"same")["file_id"]) for _ in range(2)]
    ivs = set()
    for record in records:
        for box in (record["content"], record["name"], record["wrapped_dek"]):
            assert len(base64.b64decode(box["iv"])) == 12
            assert len(base64.b64decode(box["tag"])) == 16
            ivs.add(box["iv"])
        assert len(base64.b64decode(record["wrapped_dek"]["ciphertext"])) == 32
    assert len(ivs) == 6
    assert records[0]["wrapped_dek"]["ciphertext"] != records[1]["wrapped_dek"]["ciphertext"]


def flip(encoded):
    data = bytearray(base64.b64decode(encoded))
    data[0] ^= 1
    return base64.b64encode(data).decode()


METADATA_FIELDS = [
    ("content", "iv"), ("content", "tag"),
    ("name", "ciphertext"), ("name", "iv"), ("name", "tag"),
    ("wrapped_dek", "ciphertext"), ("wrapped_dek", "iv"), ("wrapped_dek", "tag"),
]


@pytest.mark.parametrize("section, field", METADATA_FIELDS)
def test_tampered_metadata_field(local, section, field):
    client = client_for(local)
    file_id = upload(client, b"hello")["file_id"]
    metadata = local.load_metadata(file_id)
    metadata[section][field] = flip(metadata[section][field])
    (local.folder / f"{file_id}.json").write_text(json.dumps(metadata))
    assert client.get(f"/download/{file_id}").status_code == 403


@pytest.mark.parametrize(
    "change",
    [
        {"size": 4}, {"uploaded_at": "2020-01-01T00:00:00+00:00"}, {"algorithm": "none"},
        {"version": 2}, {"content": None}, {"content": {"iv": "AAAA", "tag": "AAAA"}},
        {"wrapped_dek": "junk"},
    ],
)
def test_tampered_metadata_value(local, change):
    client = client_for(local)
    file_id = upload(client, b"hello")["file_id"]
    metadata = {**local.load_metadata(file_id), **change}
    (local.folder / f"{file_id}.json").write_text(json.dumps(metadata))
    assert client.get(f"/download/{file_id}").status_code == 403


@pytest.mark.parametrize("raw", [b"", b"[]", b"null", b"\xff\xfe"])
def test_unreadable_metadata(local, raw):
    client = client_for(local)
    file_id = upload(client, b"hello")["file_id"]
    (local.folder / f"{file_id}.json").write_bytes(raw)
    assert client.get(f"/download/{file_id}").status_code == 403
    assert client.get("/files").json() == [{"file_id": file_id, "tampered": True}]


@pytest.mark.parametrize("change", [lambda b: b[:-1], lambda b: b + b"x", lambda b: b"X" + b[1:], lambda b: b""])
def test_tampered_ciphertext(local, change):
    client = client_for(local)
    file_id = upload(client, b"hello")["file_id"]
    path = local.folder / f"{file_id}.bin"
    path.write_bytes(change(path.read_bytes()))
    response = client.get(f"/download/{file_id}")
    assert response.status_code == 403
    assert "Integrity check failed" in response.json()["detail"]


def test_swapping_two_files_is_detected(local):
    client = client_for(local)
    a, b = (upload(client, data)["file_id"] for data in (b"aaaaa", b"bbbbb"))
    for suffix in (".bin", ".json"):
        path_a, path_b = local.folder / (a + suffix), local.folder / (b + suffix)
        content_a, content_b = path_a.read_bytes(), path_b.read_bytes()
        path_a.write_bytes(content_b)
        path_b.write_bytes(content_a)
        assert client.get(f"/download/{a}").status_code == 403


def test_wrong_master_key(local):
    file_id = upload(client_for(local), b"hello")["file_id"]
    assert client_for(local, os.urandom(32)).get(f"/download/{file_id}").status_code == 403


def test_size_limit(local):
    client = client_for(local)
    assert upload(client, bytes(MAX_UPLOAD_BYTES))["size"] == MAX_UPLOAD_BYTES
    for size in (MAX_UPLOAD_BYTES + 1, MAX_UPLOAD_BYTES + 2**20):
        response = client.post("/upload", files={"file": ("big", bytes(size))})
        assert response.status_code == 413
    assert len(local.newest_ids(10)) == 1


def test_bad_requests(local):
    client = client_for(local)
    assert client.post("/upload", content=b"raw").status_code == 400
    assert client.post("/upload", files={"other": ("a", b"x")}).status_code == 400
    headers = {"Content-Type": "multipart/form-data; boundary=x"}
    assert client.post("/upload", content=b"garbage", headers=headers).status_code == 400
    assert client.get("/download/..%2F..%2Fetc%2Fpasswd").status_code == 404
    assert client.get("/download/not-an-id").status_code == 422


def test_file_name_loses_its_path(local):
    assert upload(client_for(local), b"x", "..\\..\\evil.txt")["name"] == "evil.txt"


@pytest.mark.parametrize("value", ["", "short", base64.b64encode(bytes(16)).decode(), "é" * 44])
def test_bad_master_key_is_refused(value):
    with pytest.raises(ValueError, match="MASTER_KEY"):
        parse_master_key(value)
