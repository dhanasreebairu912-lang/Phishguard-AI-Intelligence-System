"""
PhishGuard Isolated File Processing Microservice.
Handles EML, MSG, PDF, DOCX, TXT, and image OCR / QR decoding securely
inside a read-only container with temporary storage cleanup and ZIP-bomb guards.
"""

import hashlib
import io
import os
import re
import tempfile
import zipfile
from pathlib import Path
from email import policy
from email.parser import BytesParser

from fastapi import FastAPI, File, HTTPException, UploadFile
from pypdf import PdfReader
from docx import Document
from PIL import Image
import pytesseract

try:
    from pyzbar.pyzbar import decode as qr_decode
except ImportError:
    qr_decode = None

try:
    import extract_msg
except ImportError:
    extract_msg = None

try:
    import clamd
except ImportError:
    clamd = None

app = FastAPI(title="PhishGuard File Processor", version="1.0.0")

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_SIZE_BYTES", str(10 * 1024 * 1024)))
MAX_EXTRACTED_BYTES = 25 * 1024 * 1024
MAX_ZIP_ENTRIES = 500
MAX_ZIP_RATIO = 100

ALLOWED_EXTENSIONS = {".eml", ".msg", ".txt", ".pdf", ".docx", ".png", ".jpg", ".jpeg", ".webp"}


def detect_magic(data: bytes) -> str:
    if data.startswith(b"%PDF"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"PK\x03\x04"):
        return "application/zip"
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        return "application/vnd.ms-outlook"
    if b"\x00" not in data[:4096]:
        return "text/plain"
    return "application/octet-stream"


def check_zip_bomb(data: bytes) -> None:
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise HTTPException(status_code=400, detail="ZIP entry limit exceeded.")
        for info in infos:
            if ".." in info.filename or info.filename.startswith("/"):
                raise HTTPException(status_code=400, detail="Unsafe path inside archive.")
            comp = max(info.compress_size, 1)
            if info.file_size > 1024 * 1024 and (info.file_size / comp) > MAX_ZIP_RATIO:
                raise HTTPException(status_code=400, detail="Potential ZIP bomb detected.")
            total += info.file_size
            if total > MAX_EXTRACTED_BYTES:
                raise HTTPException(status_code=400, detail="Extracted content exceeds 25 MB limit.")


def redact_sensitive(text: str) -> str:
    text = re.sub(r"(?i)(password|passwd|passcode)\s*[:=]\s*\S+", r"\1: [REDACTED_SECRET]", text)
    text = re.sub(r"(?i)(otp|pin|verification code)\s*(?:is|:|=)\s*\d{4,8}", r"\1: [REDACTED_OTP]", text)
    text = re.sub(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b", "[REDACTED_CARD]", text)
    text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]", text)
    return text


def scan_with_clamav(data: bytes) -> str:
    if not clamd:
        return "UNAVAILABLE"
    host = os.getenv("CLAMAV_HOST", "clamav")
    port = int(os.getenv("CLAMAV_PORT", "3310"))
    try:
        cd = clamd.ClamdNetworkSocket(host=host, port=port, timeout=4)
        res = cd.instream(io.BytesIO(data))
        status = res.get("stream", ("UNKNOWN",))[0]
        return "CLEAN" if status == "OK" else "FLAGGED"
    except Exception:
        return "UNAVAILABLE"


@app.get("/health")
def health():
    return {"status": "ok", "service": "phishguard-file-processor"}


@app.post("/extract")
async def extract(file: UploadFile = File(...)):
    safe_name = Path(file.filename or "upload").name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported extension: {ext}")

    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) == 0 or len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File empty or exceeds size limit.")

    magic_type = detect_magic(data)
    malware_status = scan_with_clamav(data)
    if malware_status == "FLAGGED":
        raise HTTPException(status_code=400, detail="Malware signature detected; file rejected.")

    qr_payloads = []
    text = ""
    headers = {}

    with tempfile.NamedTemporaryFile(suffix=ext, delete=True) as tmp:
        tmp.write(data)
        tmp.flush()

        if ext == ".txt":
            text = data.decode("utf-8", errors="replace")
        elif ext == ".eml":
            msg = BytesParser(policy=policy.default).parsebytes(data)
            headers = {
                "from": msg.get("From"),
                "reply_to": msg.get("Reply-To"),
                "subject": msg.get("Subject"),
                "authentication_results": msg.get("Authentication-Results"),
            }
            body = msg.get_body(preferencelist=("plain", "html"))
            text = body.get_content() if body else ""
        elif ext == ".msg" and extract_msg:
            msg = extract_msg.Message(tmp.name)
            headers = {"from": msg.sender, "subject": msg.subject}
            text = msg.body or ""
            msg.close()
        elif ext == ".pdf":
            reader = PdfReader(io.BytesIO(data))
            text = "\n".join((page.extract_text() or "") for page in reader.pages)
        elif ext == ".docx":
            check_zip_bomb(data)
            doc = Document(io.BytesIO(data))
            text = "\n".join(p.text for p in doc.paragraphs)
        elif ext in {".png", ".jpg", ".jpeg", ".webp"}:
            img = Image.open(io.BytesIO(data))
            if qr_decode:
                for obj in qr_decode(img):
                    qr_payloads.append(obj.data.decode("utf-8", errors="replace"))
            text = pytesseract.image_to_string(img)

    sanitized = redact_sensitive(text[:100_000])
    return {
        "filename": safe_name,
        "extension": ext,
        "magic_type": magic_type,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "malware_scan_status": malware_status,
        "headers": headers,
        "qr_payloads": qr_payloads,
        "sanitized_text": sanitized,
        "deleted_after_processing": True,
    }
