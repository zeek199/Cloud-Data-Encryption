"""Entry point: read settings from the environment and build the app."""
import os

from dotenv import load_dotenv

from .api import create_app
from .crypto import EnvelopeCipher, parse_master_key
from .storage import GCSStorage, LocalStorage


def _storage():
    backend = os.environ.get("STORAGE_BACKEND", "local")
    if backend == "local":
        return LocalStorage(os.environ.get("LOCAL_STORE_DIR", "encrypted_store"))
    if backend == "gcs":
        bucket = os.environ.get("GCS_BUCKET")
        if not bucket:
            raise ValueError("STORAGE_BACKEND=gcs needs GCS_BUCKET")
        return GCSStorage(bucket)
    raise ValueError(f"STORAGE_BACKEND must be 'local' or 'gcs', not {backend!r}")


load_dotenv()
app = create_app(EnvelopeCipher(parse_master_key(os.environ.get("MASTER_KEY", ""))), _storage())
