"""Private local storage for validated uploads."""
import hashlib
import os
from pathlib import Path
from uuid import uuid4

from fastapi import HTTPException, UploadFile

EMAIL_MAX_BYTES = 2 * 1024 * 1024
IMAGE_MAX_BYTES = 5 * 1024 * 1024


def storage_root() -> Path:
    root = Path(os.environ.get("STORAGE_DIR", "./var/private-uploads")).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


async def save_upload(upload: UploadFile, kind: str) -> tuple[Path, dict]:
    name = (upload.filename or "upload").replace("\\", "/").split("/")[-1]
    extension = Path(name).suffix.lower()
    if kind == "EMAIL":
        if extension != ".eml":
            raise HTTPException(415, "Email uploads must use the .eml extension.")
        limit = EMAIL_MAX_BYTES
        allowed_types = {"message/rfc822", "application/octet-stream", "text/plain"}
    else:
        if extension not in {".png", ".jpg", ".jpeg", ".webp"}:
            raise HTTPException(415, "QR uploads must be PNG, JPEG, or WebP images.")
        limit = IMAGE_MAX_BYTES
        allowed_types = {"image/png", "image/jpeg", "image/webp", "application/octet-stream"}
    media_type = (upload.content_type or "application/octet-stream").lower()
    if media_type not in allowed_types:
        raise HTTPException(415, "The declared file type does not match an accepted upload type.")
    data = await upload.read(limit + 1)
    if not data or len(data) > limit:
        raise HTTPException(413, "The uploaded file is empty or exceeds the size limit.")
    if kind == "EMAIL" and b"\x00" in data[:8192]:
        raise HTTPException(415, "The email file does not look like a text message file.")
    if kind == "QR":
        signatures = ((b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"), (b"RIFF", ".webp"))
        if not any(data.startswith(sig) and (extension == ext or (ext == ".jpg" and extension == ".jpeg")) for sig, ext in signatures):
            raise HTTPException(415, "The file content does not match its image extension.")
    safe_suffix = extension if extension else ".bin"
    generated_name = f"{uuid4().hex}{safe_suffix}"
    root = storage_root()
    path = (root / generated_name).resolve()
    if path.parent != root:
        raise HTTPException(400, "Invalid upload path.")
    with path.open("xb") as stream:
        stream.write(data)
    metadata = {
        "original_name": name[:255],
        "generated_name": generated_name,
        "media_type": media_type,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    return path, metadata
