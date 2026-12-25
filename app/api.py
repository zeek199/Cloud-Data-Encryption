import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path as FilePath
from typing import Annotated
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Path, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .crypto import EnvelopeCipher, TamperedError
from .storage import NotFound, Storage
from .uploads import read_upload

STATIC = FilePath(__file__).parent / "static"
LIST_LIMIT = 100
STREAM_CHUNK = 256 * 1024
TAMPERED = "Integrity check failed: the file or its metadata was modified, or the master key changed."
UPLOAD_FORM = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {"file": {"type": "string", "format": "binary"}},
                }
            }
        },
    }
}
# The strict pattern also keeps ids from being used to reach other paths.
FileId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]


def _timed(func, *args):
    start = time.perf_counter()
    result = func(*args)
    return result, round((time.perf_counter() - start) * 1000, 3)


def create_app(cipher: EnvelopeCipher, storage: Storage) -> FastAPI:
    app = FastAPI(title="Cloud data encryption")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        if request.url.path != "/docs":  # the API docs page loads from a CDN
            response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

    @app.post("/upload", status_code=201, openapi_extra=UPLOAD_FORM)
    async def upload(request: Request):
        name, plaintext = await read_upload(request)
        file_id = uuid.uuid4().hex
        (ciphertext, metadata), encrypt_ms = await run_in_threadpool(
            _timed, cipher.encrypt, file_id, name, plaintext
        )
        _, storage_ms = await run_in_threadpool(_timed, storage.save, file_id, ciphertext, metadata)
        return {
            "file_id": file_id,
            "name": name,
            "size": len(plaintext),
            "encrypt_ms": encrypt_ms,
            "storage_ms": storage_ms,
        }

    @app.get("/download/{file_id}")
    def download(file_id: FileId):
        def load():
            return storage.load_metadata(file_id), storage.load_ciphertext(file_id)

        try:
            (metadata, ciphertext), storage_ms = _timed(load)
        except NotFound:
            raise HTTPException(404, "No such file.") from None
        try:
            (info, plaintext), decrypt_ms = _timed(cipher.decrypt, file_id, metadata, ciphertext)
        except TamperedError:
            raise HTTPException(403, TAMPERED) from None

        # Every byte is verified by now, so streaming cannot leak unchecked data.
        view = memoryview(plaintext)
        chunks = (bytes(view[i : i + STREAM_CHUNK]) for i in range(0, len(view), STREAM_CHUNK))
        return StreamingResponse(
            chunks,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f"attachment; filename*=UTF-8''{quote(info.name, safe='')}",
                "X-Decrypt-Ms": str(decrypt_ms),
                "X-Storage-Ms": str(storage_ms),
            },
        )

    @app.get("/files")
    def files():
        """The newest files. Ones that fail their integrity check are flagged."""

        def describe(file_id):
            try:
                info = cipher.read_info(file_id, storage.load_metadata(file_id))
            except TamperedError:
                return {"file_id": file_id, "tampered": True}
            except NotFound:
                return None
            return {"file_id": file_id, "tampered": False, **vars(info)}

        with ThreadPoolExecutor(8) as pool:
            entries = pool.map(describe, storage.newest_ids(LIST_LIMIT))
            return [entry for entry in entries if entry]

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
