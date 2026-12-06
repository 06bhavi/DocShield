"""OCR-based PII discovery, visual card classification, QR detection, and Verhoeff validation."""

import io
import os
import re
import shutil
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
from PIL import Image

try:
    import pytesseract
except ImportError:
    pytesseract = None

_D_TABLE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P_TABLE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

AADHAAR_REGEX = re.compile(r"\b([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})\b")
PAN_REGEX = re.compile(r"\b([A-Z]{5}\d{4}[A-Z])\b")
PASSPORT_REGEX = re.compile(r"\b([A-Z][1-9]\d{6})\b")
DOB_REGEX = re.compile(r"\b(\d{2}[/-]\d{2}[/-]\d{4})\b")


def verify_verhoeff(num_str: str) -> bool:
    """Verify a 12-digit Aadhaar number using the official Verhoeff checksum algorithm."""
    digits = re.sub(r"\D", "", num_str)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, item in enumerate(reversed(digits)):
        c = _D_TABLE[c][_P_TABLE[i % 8][int(item)]]
    return c == 0


def compute_verhoeff_digit(partial_digits: str) -> str:
    """Compute the trailing Verhoeff check digit for an 11-digit prefix."""
    c = 0
    for i, item in enumerate(reversed(partial_digits)):
        c = _D_TABLE[c][_P_TABLE[(i + 1) % 8][int(item)]]
    for d in range(10):
        if _D_TABLE[c][d] == 0:
            return str(d)
    return "0"


def _find_tesseract_binary() -> Optional[str]:
    """Locate Tesseract binary in PATH or standard Windows install locations."""
    found = shutil.which("tesseract")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    ):
        if os.path.exists(candidate):
            return candidate
    return None


def _detect_card_bounds(img: Image.Image) -> Tuple[int, int, int, int]:
    """Detect the inner ID card bounding box when a photo has surrounding margins/background."""
    w, h = img.size
    arr = np.asarray(img.convert("RGB"), dtype=np.float32)

    p = max(6, min(w, h) // 25)
    corners = np.concatenate([
        arr[:p, :p].reshape(-1, 3),
        arr[:p, -p:].reshape(-1, 3),
        arr[-p:, :p].reshape(-1, 3),
        arr[-p:, -p:].reshape(-1, 3),
    ], axis=0)
    bg_color = np.median(corners, axis=0)
    corner_spread = float(np.mean(np.std(corners, axis=0)))

    gray = np.mean(arr, axis=2)
    gx = np.abs(np.diff(gray, axis=1, prepend=gray[:, :1]))
    gy = np.abs(np.diff(gray, axis=0, prepend=gray[:1, :]))
    edge_mask = (gx + gy) > 18.0

    if corner_spread < 18.0:
        dist = np.linalg.norm(arr - bg_color, axis=2)
        fg_mask = (dist > 14.0) | edge_mask
    else:
        fg_mask = edge_mask

    row_hits = np.where(np.sum(fg_mask, axis=1) > max(6, int(w * 0.04)))[0]
    col_hits = np.where(np.sum(fg_mask, axis=0) > max(6, int(h * 0.04)))[0]

    if len(row_hits) == 0 or len(col_hits) == 0:
        return 0, 0, w, h

    x1, x2 = int(col_hits[0]), int(col_hits[-1])
    y1, y2 = int(row_hits[0]), int(row_hits[-1])

    if (x2 - x1) * (y2 - y1) < 0.20 * w * h:
        return 0, 0, w, h
    return x1, y1, x2, y2


def _find_bw_qr_in_roi(
    rgb_arr: np.ndarray,
    rx1: int,
    ry1: int,
    rx2: int,
    ry2: int,
    card_box: Tuple[int, int, int, int],
) -> Optional[Tuple[List[int], float]]:
    """Find a dense 2D checkerboard black-and-white QR module block inside an ROI."""
    cx1, cy1, cx2, cy2 = card_box
    roi_rgb = rgb_arr[ry1:ry2, rx1:rx2]
    if roi_rgb.size == 0:
        return None

    gray = np.mean(roi_rgb, axis=2)
    color_spread = np.max(roi_rgb, axis=2) - np.min(roi_rgb, axis=2)
    bw_mask = color_spread < 65.0

    gx = np.abs(np.diff(gray, axis=1, prepend=gray[:, :1]))
    gy = np.abs(np.diff(gray, axis=0, prepend=gray[:1, :]))
    h_edges = (gx > 38.0) & bw_mask
    v_edges = (gy > 38.0) & bw_mask
    dense_bw = h_edges | v_edges

    ys, xs = np.where(dense_bw)
    if len(xs) < 150:
        return None

    qx1 = rx1 + int(np.percentile(xs, 3))
    qx2 = rx1 + int(np.percentile(xs, 98))
    qy1 = ry1 + int(np.percentile(ys, 3))
    qy2 = ry1 + int(np.percentile(ys, 98))
    bw, bh = qx2 - qx1, qy2 - qy1
    if bw < 32 or bh < 32:
        return None
    aspect = bw / max(1, bh)
    if aspect < 0.60 or aspect > 1.65:
        return None

    # Measure 2D checkerboard balance & edge density inside the candidate QR box
    bx1, by1, bx2, by2 = qx1 - rx1, qy1 - ry1, qx2 - rx1, qy2 - ry1
    h_cnt = int(np.sum(h_edges[by1:by2, bx1:bx2]))
    v_cnt = int(np.sum(v_edges[by1:by2, bx1:bx2]))
    if h_cnt < 90 or v_cnt < 90:
        return None
    if min(h_cnt, v_cnt) / max(1, max(h_cnt, v_cnt)) < 0.50:
        return None

    density = float(np.sum(dense_bw[by1:by2, bx1:bx2])) / max(1, bw * bh)
    if density < 0.12:
        return None

    box = [max(cx1, qx1 - 4), max(cy1, qy1 - 4), min(cx2, qx2 + 4), min(cy2, qy2 + 4)]
    score = float(min(h_cnt, v_cnt)) * density
    return box, score


def _detect_qr_region(
    img: Image.Image,
    card_box: Tuple[int, int, int, int],
    doc_type: Optional[str] = None,
) -> Optional[List[int]]:
    """Locate the high-contrast black-and-white QR block inside the card."""
    cx1, cy1, cx2, cy2 = card_box
    cw, ch = cx2 - cx1, cy2 - cy1
    if cw < 120 or ch < 80:
        return None

    rgb_arr = np.asarray(img.convert("RGB"), dtype=np.float32)

    if doc_type == "PAN":
        left_hit = _find_bw_qr_in_roi(
            rgb_arr, cx1 + int(cw * 0.02), cy1 + int(ch * 0.52), cx1 + int(cw * 0.34), cy2 - int(ch * 0.02), card_box
        )
        if left_hit:
            return left_hit[0]

    right_hit = _find_bw_qr_in_roi(
        rgb_arr, cx1 + int(cw * 0.56), cy1 + int(ch * 0.16), cx2 - int(cw * 0.02), cy1 + int(ch * 0.84), card_box
    )
    if right_hit:
        return right_hit[0]

    if doc_type != "PAN":
        left_hit = _find_bw_qr_in_roi(
            rgb_arr, cx1 + int(cw * 0.02), cy1 + int(ch * 0.52), cx1 + int(cw * 0.34), cy2 - int(ch * 0.02), card_box
        )
        if left_hit:
            return left_hit[0]

    return None


def _detect_card_type_visually(img: Image.Image, card_box: Tuple[int, int, int, int]) -> str:
    """Distinguish PAN vs AADHAAR vs PASSPORT using tricolor/red bands, card tint, and QR geometry."""
    cx1, cy1, cx2, cy2 = card_box
    cw, ch = cx2 - cx1, cy2 - cy1
    if cw < 80 or ch < 60:
        return "AADHAAR"

    rgb = np.asarray(img.convert("RGB"), dtype=np.float32)
    top_band = rgb[cy1 : cy1 + max(12, int(ch * 0.28)), cx1 + int(cw * 0.08) : cx2 - int(cw * 0.08)]
    r, g, b = top_band[:, :, 0], top_band[:, :, 1], top_band[:, :, 2]

    # 1. Aadhaar signals: saffron/orange + green tricolor at top, or red bottom strip
    saffron_ratio = float(np.mean((r > 150) & ((r - b) > 35) & (r > g + 8)))
    green_ratio = float(np.mean((g > 100) & ((g - r) > 12) & ((g - b) > 15)))
    bottom_band = rgb[cy1 + int(ch * 0.78) : cy2, cx1 + int(cw * 0.08) : cx2 - int(cw * 0.08)]
    br, bg, bb = bottom_band[:, :, 0], bottom_band[:, :, 1], bottom_band[:, :, 2]
    red_line_ratio = float(np.mean((br > 140) & ((br - bg) > 45) & ((br - bb) > 45)))

    if (saffron_ratio > 0.025 and green_ratio > 0.015) or red_line_ratio > 0.03:
        return "AADHAAR"

    # 2. Physical PAN cards have a strong blue/cyan interior tint across the card body
    interior = rgb[cy1 + int(ch * 0.08) : cy2 - int(ch * 0.12), cx1 + int(cw * 0.08) : cx2 - int(cw * 0.08)]
    ir, ib = interior[:, :, 0], interior[:, :, 2]
    interior_blue_ratio = float(np.mean((ib - ir) > 15))
    top_blue_ratio = float(np.mean((b - r) > 14))
    if interior_blue_ratio > 0.30 or top_blue_ratio > 0.35:
        return "PAN"

    # 3. Compare dense 2D QR scores: e-PAN places QR on bottom-left; Aadhaar places QR on right
    right_qr = _find_bw_qr_in_roi(
        rgb, cx1 + int(cw * 0.56), cy1 + int(ch * 0.16), cx2 - int(cw * 0.02), cy1 + int(ch * 0.84), card_box
    )
    left_qr = _find_bw_qr_in_roi(
        rgb, cx1 + int(cw * 0.02), cy1 + int(ch * 0.52), cx1 + int(cw * 0.34), cy2 - int(ch * 0.02), card_box
    )
    right_score = right_qr[1] if right_qr else 0.0
    left_score = left_qr[1] if left_qr else 0.0

    if left_score > right_score and left_score > 0:
        return "PAN"
    if right_score > left_score and right_score > 0:
        return "AADHAAR"

    if float(np.mean(top_band)) < 75:
        return "PASSPORT"

    return "AADHAAR"


def _infer_type_from_filename(filename_hint: Optional[str]) -> Optional[str]:
    """Infer ID card type from uploaded filename when explicit hint or OCR text is missing."""
    if not filename_hint:
        return None
    low = filename_hint.lower()
    if "pan" in low:
        return "PAN"
    if "passport" in low:
        return "PASSPORT"
    if "aadhaar" in low or "aadhar" in low or "adhar" in low or "uidai" in low:
        return "AADHAAR"
    return None


def _default_layout_regions(
    img: Image.Image, doc_type: str, card_box: Tuple[int, int, int, int]
) -> Dict[str, List[int]]:
    """Compute normalized field regions relative to the detected ID card bounding box."""
    cx1, cy1, cx2, cy2 = card_box
    cw, ch = cx2 - cx1, cy2 - cy1

    if doc_type == "PAN":
        rgb_arr = np.asarray(img.convert("RGB"), dtype=np.float32)
        left_hit = _find_bw_qr_in_roi(
            rgb_arr, cx1 + int(cw * 0.02), cy1 + int(ch * 0.52), cx1 + int(cw * 0.34), cy2 - int(ch * 0.02), card_box
        )
        right_hit = _find_bw_qr_in_roi(
            rgb_arr, cx1 + int(cw * 0.54), cy1 + int(ch * 0.18), cx2 - int(cw * 0.02), cy1 + int(ch * 0.82), card_box
        )
        # Physical NSDL PAN card (QR on right, PAN number near middle-left)
        if right_hit and (not left_hit or right_hit[1] > left_hit[1]):
            return {
                "id_number_prefix": [cx1 + int(cw * 0.22), cy1 + int(ch * 0.36), cx1 + int(cw * 0.39), cy1 + int(ch * 0.47)],
                "id_number_full": [cx1 + int(cw * 0.22), cy1 + int(ch * 0.36), cx1 + int(cw * 0.48), cy1 + int(ch * 0.47)],
                "dob": [cx1 + int(cw * 0.06), cy1 + int(ch * 0.78), cx1 + int(cw * 0.28), cy1 + int(ch * 0.90)],
                "qr_code": right_hit[0],
            }
        # Modern e-PAN 2.0 (QR at bottom-left, PAN number bottom-center)
        qr_box = left_hit[0] if left_hit else [
            cx1 + int(cw * 0.04), cy1 + int(ch * 0.62), cx1 + int(cw * 0.26), cy1 + int(ch * 0.94)
        ]
        return {
            "id_number_prefix": [cx1 + int(cw * 0.30), cy1 + int(ch * 0.65), cx1 + int(cw * 0.49), cy1 + int(ch * 0.79)],
            "id_number_full": [cx1 + int(cw * 0.30), cy1 + int(ch * 0.65), cx1 + int(cw * 0.62), cy1 + int(ch * 0.79)],
            "dob": [cx1 + int(cw * 0.14), cy1 + int(ch * 0.50), cx1 + int(cw * 0.46), cy1 + int(ch * 0.61)],
            "qr_code": qr_box,
        }
    if doc_type == "PASSPORT":
        return {
            "id_number_prefix": [cx1 + int(cw * 0.40), cy1 + int(ch * 0.46), cx1 + int(cw * 0.56), cy1 + int(ch * 0.57)],
            "id_number_full": [cx1 + int(cw * 0.40), cy1 + int(ch * 0.46), cx1 + int(cw * 0.70), cy1 + int(ch * 0.57)],
            "dob": [cx1 + int(cw * 0.26), cy1 + int(ch * 0.37), cx1 + int(cw * 0.52), cy1 + int(ch * 0.46)],
            "address": [cx1 + int(cw * 0.26), cy1 + int(ch * 0.57), cx1 + int(cw * 0.86), cy1 + int(ch * 0.69)],
        }

    qr_box = _detect_qr_region(img, card_box, doc_type="AADHAAR") or [
        cx1 + int(cw * 0.68), cy1 + int(ch * 0.25), cx1 + int(cw * 0.95), cy1 + int(ch * 0.74)
    ]
    return {
        "id_number_prefix": [cx1 + int(cw * 0.28), cy1 + int(ch * 0.73), cx1 + int(cw * 0.52), cy1 + int(ch * 0.85)],
        "id_number_full": [cx1 + int(cw * 0.28), cy1 + int(ch * 0.73), cx1 + int(cw * 0.68), cy1 + int(ch * 0.85)],
        "dob": [cx1 + int(cw * 0.32), cy1 + int(ch * 0.44), cx1 + int(cw * 0.65), cy1 + int(ch * 0.55)],
        "address": [cx1 + int(cw * 0.28), cy1 + int(ch * 0.55), cx1 + int(cw * 0.68), cy1 + int(ch * 0.68)],
        "qr_code": qr_box,
    }


def analyze_id_document(
    png_bytes: bytes,
    width: int,
    height: int,
    hint_doc_type: Optional[str] = None,
    extra_text: str = "",
    filename_hint: Optional[str] = None,
) -> Dict[str, Any]:
    """Run OCR (if Tesseract is available) + PDF text + visual card/QR detection."""
    ocr_text = extra_text.strip()
    ocr_mode = "PDF_TEXT_EXTRACTOR" if ocr_text else "CARD_LAYOUT_AUTO_DETECT"
    detected_boxes: Dict[str, List[int]] = {}

    with Image.open(io.BytesIO(png_bytes)) as img:
        card_box = _detect_card_bounds(img)

        tess_bin = _find_tesseract_binary()
        if pytesseract is not None and tess_bin:
            try:
                pytesseract.pytesseract.tesseract_cmd = tess_bin
                ocr_data = pytesseract.image_to_data(img, output_type=pytesseract.Output.DICT)
                words = [w for w in ocr_data.get("text", []) if w and w.strip()]
                tess_text = " ".join(words)
                ocr_text = f"{ocr_text} {tess_text}".strip()
                ocr_mode = "TESSERACT_OCR"

                for i, word in enumerate(ocr_data.get("text", [])):
                    clean_w = word.strip()
                    if not clean_w:
                        continue
                    x = ocr_data["left"][i]
                    y = ocr_data["top"][i]
                    w_box = ocr_data["width"][i]
                    h_box = ocr_data["height"][i]
                    if DOB_REGEX.search(clean_w) and "dob" not in detected_boxes:
                        detected_boxes["dob"] = [max(0, x - 6), max(0, y - 4), x + w_box + 8, y + h_box + 6]
                    if PAN_REGEX.search(clean_w):
                        detected_boxes["id_number_prefix"] = [max(0, x - 4), max(0, y - 4), x + int(w_box * 0.6), y + h_box + 6]
                        detected_boxes["id_number_full"] = [max(0, x - 4), max(0, y - 4), x + w_box + 6, y + h_box + 6]
            except Exception:
                ocr_mode = "PDF_TEXT_EXTRACTOR" if ocr_text else "CARD_LAYOUT_AUTO_DETECT"

        upper_text = ocr_text.upper()
        clean_hint = hint_doc_type.upper() if hint_doc_type and hint_doc_type.upper() != "AUTO" else None

        if clean_hint:
            doc_type = clean_hint
        elif PAN_REGEX.search(upper_text) or "INCOME TAX" in upper_text or "PERMANENT ACCOUNT" in upper_text:
            doc_type = "PAN"
        elif "PASSPORT" in upper_text or PASSPORT_REGEX.search(upper_text):
            doc_type = "PASSPORT"
        elif AADHAAR_REGEX.search(upper_text) or "AADHAAR" in upper_text or "GOVERNMENT OF INDIA" in upper_text:
            doc_type = "AADHAAR"
        elif inferred := _infer_type_from_filename(filename_hint):
            doc_type = inferred
        else:
            doc_type = _detect_card_type_visually(img, card_box)

        extracted_id = None
        verhoeff_valid = None
        if m := AADHAAR_REGEX.search(upper_text):
            extracted_id = re.sub(r"\D", "", m.group(1))
            verhoeff_valid = verify_verhoeff(extracted_id)
        elif m := PAN_REGEX.search(upper_text):
            extracted_id = m.group(1)
        elif m := PASSPORT_REGEX.search(upper_text):
            extracted_id = m.group(1)

        dob_match = DOB_REGEX.search(upper_text)
        fallback_boxes = _default_layout_regions(img, doc_type, card_box)
        for k, box in fallback_boxes.items():
            detected_boxes.setdefault(k, box)

    return {
        "doc_type": doc_type,
        "pii_classification": "HIGH_SENSITIVITY_PII",
        "ocr_mode": ocr_mode,
        "card_bounds": list(card_box),
        "detected_fields": {
            "id_number": bool(extracted_id or "id_number_prefix" in detected_boxes),
            "dob": bool(dob_match or "dob" in detected_boxes),
            "address": "address" in detected_boxes,
            "qr_code": "qr_code" in detected_boxes,
            "verhoeff_checksum_valid": verhoeff_valid,
        },
        "extracted_id_preview": (f"XXXX-XXXX-{extracted_id[-4:]}" if extracted_id and len(extracted_id) >= 4 else None),
        "raw_extracted_id": extracted_id,
        "regions": detected_boxes,
    }
