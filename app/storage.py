"""Where encrypted files live. A backend only ever receives ciphertext and metadata.

Each file is two objects: <id>.bin (ciphertext) and <id>.json (metadata). The
metadata is written last, so a half-finished upload is never listed.
"""
import json
import os
from pathlib import Path
from typing import Protocol


class NotFound(Exception):
    pass


class Storage(Protocol):
    def save(self, file_id: str, ciphertext: bytes, metadata: dict) -> None: ...
    def load_metadata(self, file_id: str) -> dict: ...
    def load_ciphertext(self, file_id: str) -> bytes: ...
    def newest_ids(self, limit: int) -> list[str]: ...


def _parse(raw: bytes) -> dict:
    """Unreadable metadata becomes {}, which the cipher reports as tampering."""
    try:
        return json.loads(raw)
    except ValueError:
        return {}


class LocalStorage:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def save(self, file_id: str, ciphertext: bytes, metadata: dict) -> None:
        self._write(f"{file_id}.bin", ciphertext)
        self._write(f"{file_id}.json", json.dumps(metadata, indent=2).encode())

    def load_metadata(self, file_id: str) -> dict:
        return _parse(self._read(f"{file_id}.json"))

    def load_ciphertext(self, file_id: str) -> bytes:
        return self._read(f"{file_id}.bin")

    def newest_ids(self, limit: int) -> list[str]:
        paths = sorted(self.folder.glob("*.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True)
        return [p.stem for p in paths[:limit]]

    def _write(self, name: str, data: bytes) -> None:
        temp = self.folder / f"{name}.tmp"
        temp.write_bytes(data)
        os.replace(temp, self.folder / name)

    def _read(self, name: str) -> bytes:
        try:
            return (self.folder / name).read_bytes()
        except FileNotFoundError:
            raise NotFound(name) from None


class GCSStorage:
    def __init__(self, bucket: str):
        from google.cloud import storage  # only needed for this backend

        # Credentials come from the environment: the Cloud Run service account,
        # or `gcloud auth application-default login` on a laptop.
        self.bucket = storage.Client().bucket(bucket)

    def save(self, file_id: str, ciphertext: bytes, metadata: dict) -> None:
        self._write(f"{file_id}.bin", ciphertext, "application/octet-stream")
        self._write(f"{file_id}.json", json.dumps(metadata).encode(), "application/json")

    def load_metadata(self, file_id: str) -> dict:
        return _parse(self._read(f"{file_id}.json"))

    def load_ciphertext(self, file_id: str) -> bytes:
        return self._read(f"{file_id}.bin")

    def newest_ids(self, limit: int) -> list[str]:
        blobs = [b for b in self.bucket.list_blobs() if b.name.endswith(".json")]
        blobs.sort(key=lambda b: b.time_created, reverse=True)
        return [b.name.removesuffix(".json") for b in blobs[:limit]]

    def _write(self, name: str, data: bytes, content_type: str) -> None:
        # if_generation_match=0 means "create only", which also makes retries safe.
        self.bucket.blob(name).upload_from_string(
            data, content_type=content_type, if_generation_match=0
        )

    def _read(self, name: str) -> bytes:
        from google.api_core.exceptions import NotFound as BlobNotFound

        try:
            return self.bucket.blob(name).download_as_bytes()
        except BlobNotFound:
            raise NotFound(name) from None
