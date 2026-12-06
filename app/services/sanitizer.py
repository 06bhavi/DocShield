"""Secure file upload sanitization (PNG/JPEG/WEBP/PDF), EXIF stripping, and synthetic demo IDs."""

import io
from typing import Optional, Tuple
from PIL import Image, ImageDraw, ImageFont, ImageOps
import PyPDF2
import pypdfium2 as pdfium
import qrcode

from app.config import MAX_UPLOAD_BYTES

MAGIC_SIGNATURES = {
    b"\xff\xd8\xff": "JPEG",
    b"\x89PNG\r\n\x1a\n": "PNG",
    b"RIFF": "WEBP",
    b"%PDF-": "PDF",
}


class InvalidUploadError(ValueError):
    """Raised when an uploaded file fails size, magic-byte, decryption, or decoding checks."""


def _sanitize_pil_image(raw_image_bytes: bytes) -> Tuple[bytes, int, int]:
    """Verify, normalize orientation, and strip all EXIF/metadata from an image buffer."""
    with Image.open(io.BytesIO(raw_image_bytes)) as img:
        img.verify()
    with Image.open(io.BytesIO(raw_image_bytes)) as img:
        normalized = ImageOps.exif_transpose(img).convert("RGB")
        clean = Image.new("RGB", normalized.size)
        clean.paste(normalized)
        if clean.width < 200 or clean.height < 120:
            raise InvalidUploadError("Image dimensions are too small for ID verification.")
        out = io.BytesIO()
        clean.save(out, format="PNG", optimize=True)
        return out.getvalue(), clean.width, clean.height


def _render_pdf_page(raw_bytes: bytes, pdf_password: Optional[str] = None) -> Tuple[bytes, int, int]:
    """Rasterize the first PDF page so previews include vector and nested image content."""
    try:
        pdf = pdfium.PdfDocument(raw_bytes, password=(pdf_password or "").strip())
        try:
            page = pdf[0]
            try:
                page_width, page_height = page.get_size()
                scale = min(2.0, 4096 / max(page_width, page_height))
                bitmap = page.render(scale=scale)
                try:
                    clean = bitmap.to_pil().convert("RGB")
                finally:
                    bitmap.close()
            finally:
                page.close()
        finally:
            pdf.close()
    except Exception as exc:
        raise InvalidUploadError(f"Unable to render PDF page: {exc}") from exc

    out = io.BytesIO()
    clean.save(out, format="PNG", optimize=True)
    return out.getvalue(), clean.width, clean.height


def _extract_and_sanitize_pdf(raw_bytes: bytes, pdf_password: Optional[str] = None) -> Tuple[bytes, int, int, str]:
    """Decrypt (if password-protected), extract page-1 text, and sanitize its rendered preview."""
    try:
        reader = PyPDF2.PdfReader(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise InvalidUploadError(f"Invalid or corrupted PDF file: {exc}") from exc

    if reader.is_encrypted:
        pwd = (pdf_password or "").strip()
        try:
            res = reader.decrypt(pwd)
        except Exception as exc:
            raise InvalidUploadError(f"Unable to decrypt PDF: {exc}") from exc
        if res == 0:
            raise InvalidUploadError(
                "PDF is password-protected (e.g., e-Aadhaar). Please enter the PDF password and retry."
            )

    if len(reader.pages) == 0:
        raise InvalidUploadError("Uploaded PDF contains no pages.")

    try:
        extracted_text = (reader.pages[0].extract_text() or "").strip()
    except Exception as exc:
        raise InvalidUploadError(f"Unable to extract PDF text: {exc}") from exc

    png_bytes, w, h = _render_pdf_page(raw_bytes, pdf_password=pdf_password)
    return png_bytes, w, h, extracted_text


def validate_and_sanitize_document(
    raw_bytes: bytes,
    pdf_password: Optional[str] = None,
) -> Tuple[bytes, int, int, str, str]:
    """Validate magic bytes (PNG/JPEG/WEBP/PDF), sanitize to clean PNG, and return extracted text."""
    if not raw_bytes:
        raise InvalidUploadError("Uploaded file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise InvalidUploadError(f"File exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")

    detected_fmt = None
    for sig, fmt in MAGIC_SIGNATURES.items():
        if raw_bytes.startswith(sig):
            if fmt == "WEBP" and raw_bytes[8:12] != b"WEBP":
                continue
            detected_fmt = fmt
            break

    if not detected_fmt:
        raise InvalidUploadError(
            "Unsupported or disguised file format. Only valid PNG, JPEG, WEBP, or PDF files are allowed."
        )

    if detected_fmt == "PDF":
        clean_png, w, h, pdf_text = _extract_and_sanitize_pdf(raw_bytes, pdf_password=pdf_password)
        return clean_png, w, h, "PDF", pdf_text

    try:
        clean_png, w, h = _sanitize_pil_image(raw_bytes)
        return clean_png, w, h, detected_fmt, ""
    except InvalidUploadError:
        raise
    except Exception as exc:
        raise InvalidUploadError(f"Corrupted or unsafe image payload: {exc}") from exc


def validate_and_sanitize_image(raw_bytes: bytes) -> Tuple[bytes, int, int, str]:
    """Backward-compatible wrapper returning (clean_png, width, height, source_format)."""
    clean_png, w, h, fmt, _ = validate_and_sanitize_document(raw_bytes)
    return clean_png, w, h, fmt


def generate_synthetic_id_image(doc_type: str = "AADHAAR") -> bytes:
    """Generate a realistic synthetic Indian ID card image for safe testing and live demos."""
    doc_type = doc_type.upper()
    width, height = 900, 560
    img = Image.new("RGB", (width, height), (248, 250, 252))
    draw = ImageDraw.Draw(img)

    try:
        font_lg = ImageFont.truetype("arial.ttf", 30)
        font_md = ImageFont.truetype("arial.ttf", 22)
        font_sm = ImageFont.truetype("arial.ttf", 18)
        font_num = ImageFont.truetype("arialbd.ttf", 34)
    except Exception:
        font_lg = ImageFont.load_default()
        font_md = font_lg
        font_sm = font_lg
        font_num = font_lg

    if doc_type == "PAN":
        draw.rectangle([0, 0, width, 90], fill=(30, 64, 175))
        draw.text((30, 26), "INCOME TAX DEPARTMENT  |  GOVT. OF INDIA (DEMO)", fill=(255, 255, 255), font=font_lg)
        draw.rectangle([35, 130, 215, 340], fill=(203, 213, 225), outline=(100, 116, 139), width=2)
        draw.text((75, 225), "PHOTO", fill=(51, 65, 85), font=font_md)
        draw.text((250, 135), "Name: AARAV SHARMA", fill=(15, 23, 42), font=font_md)
        draw.text((250, 185), "Father's Name: RAJESH SHARMA", fill=(15, 23, 42), font=font_md)
        draw.text((250, 235), "DOB: 14/08/1999", fill=(15, 23, 42), font=font_md)
        draw.text((250, 305), "Permanent Account Number", fill=(71, 85, 105), font=font_sm)
        draw.text((250, 340), "ABCDE1234F", fill=(15, 23, 42), font=font_num)
    elif doc_type == "PASSPORT":
        draw.rectangle([0, 0, width, 90], fill=(15, 23, 42))
        draw.text((30, 26), "REPUBLIC OF INDIA  |  PASSPORT (DEMO)", fill=(248, 250, 252), font=font_lg)
        draw.rectangle([35, 130, 215, 350], fill=(203, 213, 225), outline=(100, 116, 139), width=2)
        draw.text((75, 230), "PHOTO", fill=(51, 65, 85), font=font_md)
        draw.text((250, 135), "Surname: SHARMA", fill=(15, 23, 42), font=font_md)
        draw.text((250, 180), "Given Name: AARAV", fill=(15, 23, 42), font=font_md)
        draw.text((250, 225), "DOB: 14/08/1999   Gender: M", fill=(15, 23, 42), font=font_md)
        draw.text((250, 270), "Passport No: Z4829104", fill=(15, 23, 42), font=font_num)
        draw.text((250, 330), "Address: 42 MG Road, Bengaluru 560001", fill=(51, 65, 85), font=font_sm)
        draw.text((40, 455), "P<INDSHARMA<<AARAV<<<<<<<<<<<<<<<<<<<<<<<<<", fill=(30, 41, 59), font=font_md)
        draw.text((40, 490), "Z4829104<7IND9908142M3008149<<<<<<<<<<<<<<02", fill=(30, 41, 59), font=font_md)
    else:
        draw.rectangle([0, 0, width, 24], fill=(249, 115, 22))
        draw.rectangle([0, 24, width, 48], fill=(255, 255, 255))
        draw.rectangle([0, 48, width, 72], fill=(22, 163, 74))
        draw.text((250, 18), "GOVERNMENT OF INDIA  |  DEMO ID", fill=(15, 23, 42), font=font_md)
        draw.rectangle([35, 110, 215, 330], fill=(203, 213, 225), outline=(100, 116, 139), width=2)
        draw.text((75, 210), "PHOTO", fill=(51, 65, 85), font=font_md)
        draw.text((245, 115), "Name: Aarav Sharma", fill=(15, 23, 42), font=font_md)
        draw.text((245, 160), "DOB: 14/08/1999", fill=(15, 23, 42), font=font_md)
        draw.text((245, 205), "Gender: MALE", fill=(15, 23, 42), font=font_md)
        draw.text((245, 255), "Address: 42 MG Road, Indiranagar,", fill=(51, 65, 85), font=font_sm)
        draw.text((245, 282), "Bengaluru, Karnataka - 560038", fill=(51, 65, 85), font=font_sm)

        qr = qrcode.make("SYNTHETIC_AADHAAR_DEMO_QR_AARAV_SHARMA_560038").resize((175, 175))
        img.paste(qr, (685, 115))

        draw.line([(35, 385), (865, 385)], fill=(203, 213, 225), width=2)
        draw.text((250, 415), "4991 1866 5246", fill=(15, 23, 42), font=font_num)
        draw.line([(0, 495), (width, 495)], fill=(220, 38, 38), width=4)
        draw.text((260, 510), "Mera Aadhaar, Meri Pehchaan (Synthetic Demo)", fill=(100, 116, 139), font=font_sm)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_synthetic_id_pdf(doc_type: str = "AADHAAR", pdf_password: Optional[str] = None) -> bytes:
    """Wrap a synthetic ID image inside a PDF (optionally password-protected like e-Aadhaar)."""
    png_bytes = generate_synthetic_id_image(doc_type)
    raw_pdf_buf = io.BytesIO()
    with Image.open(io.BytesIO(png_bytes)) as img:
        img.convert("RGB").save(raw_pdf_buf, format="PDF", resolution=150.0)
    raw_pdf_buf.seek(0)

    if not pdf_password:
        return raw_pdf_buf.getvalue()

    reader = PyPDF2.PdfReader(raw_pdf_buf)
    writer = PyPDF2.PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.encrypt(pdf_password)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()
