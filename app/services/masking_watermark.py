"""Irreversible image field masking, dynamic watermarks, flattened PDF export, and share QR codes."""

import base64
import io
from typing import Dict, List, Optional
from PIL import Image, ImageDraw, ImageFont
import PyPDF2
import qrcode


def apply_masking_and_watermark(
    png_bytes: bytes,
    regions: Dict[str, List[int]],
    mask_fields: List[str],
    watermark_text: str,
    extra_boxes: Optional[List[List[int]]] = None,
) -> bytes:
    """Mask selected PII regions + custom boxes permanently and overlay repeating purpose watermarks."""
    with Image.open(io.BytesIO(png_bytes)) as base_img:
        img = base_img.convert("RGBA")

    draw = ImageDraw.Draw(img)
    try:
        tag_font = ImageFont.truetype("arialbd.ttf", max(11, min(16, img.width // 55)))
        wm_font = ImageFont.truetype("arialbd.ttf", max(14, min(22, img.width // 38)))
    except Exception:
        tag_font = ImageFont.load_default()
        wm_font = tag_font

    def _draw_mask(box_coords: List[int], label: str) -> None:
        x1, y1, x2, y2 = [int(v) for v in box_coords]
        x1, x2 = max(0, min(x1, x2)), min(img.width, max(x1, x2))
        y1, y2 = max(0, min(y1, y2)), min(img.height, max(y1, y2))
        if x2 - x1 < 4 or y2 - y1 < 4:
            return
        draw.rectangle([x1, y1, x2, y2], fill=(15, 23, 42, 255), outline=(220, 38, 38, 255), width=2)
        if (x2 - x1) >= 65 and (y2 - y1) >= 18:
            draw.text((x1 + 5, max(y1 + 2, (y1 + y2) // 2 - 7)), label, fill=(248, 250, 252, 255), font=tag_font)

    for field in mask_fields:
        box = regions.get(field)
        if not box or len(box) != 4:
            continue
        label = "MASKED" if "id_number" in field else field.upper()
        _draw_mask(box, label)

    for idx, box in enumerate(extra_boxes or []):
        if isinstance(box, list) and len(box) == 4:
            _draw_mask(box, f"MASKED #{idx + 1}")

    overlay = Image.new("RGBA", (img.width * 2, img.height * 2), (0, 0, 0, 0))
    odraw = ImageDraw.Draw(overlay)
    step_x = max(260, len(watermark_text) * 11)
    step_y = max(110, img.height // 4)
    for y in range(0, overlay.height, step_y):
        offset = (y // step_y % 2) * 120
        for x in range(-200 + offset, overlay.width, step_x):
            odraw.text((x, y), watermark_text, fill=(220, 38, 38, 88), font=wm_font)

    rotated = overlay.rotate(28, resample=Image.Resampling.BICUBIC)
    cx = (rotated.width - img.width) // 2
    cy = (rotated.height - img.height) // 2
    cropped_wm = rotated.crop((cx, cy, cx + img.width, cy + img.height))

    combined = Image.alpha_composite(img, cropped_wm).convert("RGB")
    out = io.BytesIO()
    combined.save(out, format="PNG", optimize=True)
    return out.getvalue()


def stamp_live_viewer_watermark(png_bytes: bytes, viewer_ip: str, viewed_at_utc: str) -> bytes:
    """Stamp transient live session IP + timestamp in RAM before streaming to verifier."""
    with Image.open(io.BytesIO(png_bytes)) as base_img:
        img = base_img.convert("RGBA")

    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    font_size = max(10, min(16, img.width // 48))
    try:
        font = ImageFont.truetype("arialbd.ttf", font_size)
    except Exception:
        font = ImageFont.load_default()

    banner = f"VIEW-ONLY | IP: {viewer_ip} | {viewed_at_utc} UTC | NO REUSE"
    bar_h = font_size + 14
    draw.rectangle([0, img.height - bar_h, img.width, img.height], fill=(15, 23, 42, 220))
    draw.text((10, img.height - bar_h + 6), banner, fill=(250, 204, 21, 255), font=font)

    combined = Image.alpha_composite(img, overlay).convert("RGB")
    out = io.BytesIO()
    combined.save(out, format="PNG")
    return out.getvalue()


def png_to_protected_pdf(png_bytes: bytes, pdf_password: Optional[str] = None) -> bytes:
    """Flatten masked/watermarked PNG into a clean metadata-free PDF (with optional password lock)."""
    raw_pdf = io.BytesIO()
    with Image.open(io.BytesIO(png_bytes)) as img:
        img.convert("RGB").save(raw_pdf, format="PDF", resolution=150.0)
    raw_pdf.seek(0)

    if not pdf_password:
        return raw_pdf.getvalue()

    reader = PyPDF2.PdfReader(raw_pdf)
    writer = PyPDF2.PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.encrypt(pdf_password)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def generate_share_qr_b64(share_url: str) -> str:
    """Generate a base64-encoded PNG QR code pointing to a protected share link."""
    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(share_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("utf-8")
