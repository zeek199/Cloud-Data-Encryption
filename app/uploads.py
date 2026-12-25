"""Read an uploaded file into memory, never to disk.

FastAPI's own UploadFile writes anything above 1 MB to a temporary file, which
would put plaintext on disk. This uses the same parser with that turned off.
"""
from fastapi import HTTPException, Request
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
FORM_OVERHEAD = 64 * 1024  # room for multipart boundaries and headers


class _MemoryOnlyParser(MultiPartParser):
    spool_max_size = 0  # 0 tells SpooledTemporaryFile never to move to disk


def _too_large() -> HTTPException:
    return HTTPException(413, f"File is larger than the {MAX_UPLOAD_BYTES // 2**20} MB limit.")


async def _limited(request: Request):
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > MAX_UPLOAD_BYTES + FORM_OVERHEAD:
            raise _too_large()
        yield chunk


async def read_upload(request: Request) -> tuple[str, bytes]:
    """Return the file name and contents of the form field called 'file'."""
    if not request.headers.get("content-type", "").startswith("multipart/form-data"):
        raise HTTPException(400, "Send the file as multipart/form-data in a field called 'file'.")
    try:
        form = await _MemoryOnlyParser(
            request.headers, _limited(request), max_files=1, max_fields=10
        ).parse()
    except MultiPartException as exc:
        raise HTTPException(400, exc.message) from None
    try:
        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            raise HTTPException(400, "The form has no file in a field called 'file'.")
        if upload.size > MAX_UPLOAD_BYTES:
            raise _too_large()
        name = (upload.filename or "").replace("\\", "/").rsplit("/", 1)[-1][:255]
        return name or "file", await upload.read()
    finally:
        await form.close()
