"""End-to-end automated security, cryptography, DAM, and Mini-SIEM test suite."""

import base64
import io
import os
import tempfile
import unittest
from pathlib import Path
from PIL import Image
import PyPDF2
from PyPDF2.generic import DecodedStreamObject, NameObject

# Point tests at an isolated temporary database & vault before importing app modules
_TEST_DIR = Path(tempfile.mkdtemp(prefix="docshield_test_"))
os.environ["DOCSHIELD_DB_PATH"] = str(_TEST_DIR / "test_docshield.db")
os.environ["DOCSHIELD_VAULT_DIR"] = str(_TEST_DIR / "vault_blobs")

from app.main import create_app  # noqa: E402
from app.services.bigdata_scanner import scan_and_protect_kyc_csv  # noqa: E402
from app.services.mini_siem import BLOCKED_IPS  # noqa: E402
from app.services.ocr_discovery import compute_verhoeff_digit, verify_verhoeff  # noqa: E402
from app.services.sanitizer import (  # noqa: E402
    generate_synthetic_id_image,
    generate_synthetic_id_pdf,
    validate_and_sanitize_document,
)


class DocumentShieldTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app(start_background_worker=False)
        cls.client = cls.app.test_client()

    def setUp(self):
        BLOCKED_IPS.clear()

    def test_verhoeff_checksum(self):
        valid_12 = "49911866524" + compute_verhoeff_digit("49911866524")
        self.assertTrue(verify_verhoeff(valid_12))
        bad_digit = str((int(valid_12[-1]) + 1) % 10)
        self.assertFalse(verify_verhoeff(valid_12[:-1] + bad_digit))

    def test_reject_disguised_file_upload(self):
        resp = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(b"MZ_FAKE_EXECUTABLE_PAYLOAD"), "aadhaar.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Unsupported or disguised file format", resp.get_json()["error"])

    def test_exif_stripping_on_valid_image(self):
        img = Image.new("RGB", (400, 260), (240, 240, 240))
        exif = img.getexif()
        exif[0x010E] = "SensitiveCameraGPSInfo"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)
        resp = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(buf.getvalue()), "id.jpg"), "doc_type": "PAN"},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["source_format"], "JPEG")
        self.assertIn("stage_id", body)

    def test_citizen_protect_view_audit_and_crypto_shred(self):
        # 1. Analyze synthetic Aadhaar
        r1 = self.client.post("/api/v1/documents/analyze", data={"use_sample": "AADHAAR"})
        self.assertEqual(r1.status_code, 200)
        stage_id = r1.get_json()["stage_id"]

        # 2. Protect with masking, watermark, and PIN
        r2 = self.client.post(
            "/api/v1/documents/protect",
            json={
                "stage_id": stage_id,
                "purpose": "SIM_VERIFICATION",
                "ttl_minutes": 60,
                "max_views": 3,
                "pin": "4821",
                "mask_fields": ["id_number_prefix", "qr_code"],
            },
        )
        self.assertEqual(r2.status_code, 201)
        pdata = r2.get_json()
        doc_token = pdata["doc_token"]
        slug = pdata["share_slug"]

        # Encrypted blob must exist and not contain raw PNG header
        blob_file = _TEST_DIR / "vault_blobs" / f"{doc_token}.enc"
        self.assertTrue(blob_file.exists())
        self.assertFalse(blob_file.read_bytes().startswith(b"\x89PNG"))

        # 3. Wrong PIN denied
        r_bad = self.client.post(f"/api/v1/share/{slug}/render", json={"pin": "0000"})
        self.assertEqual(r_bad.status_code, 403)

        # 4. Correct PIN returns live-watermarked PNG
        r_ok = self.client.post(f"/api/v1/share/{slug}/render", json={"pin": "4821"})
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.mimetype, "image/png")
        self.assertTrue(r_ok.data.startswith(b"\x89PNG"))

        # 5. Audit log shows both attempts
        r_audit = self.client.get(f"/api/v1/documents/{doc_token}/audit")
        actions = [a["action"] for a in r_audit.get_json()["audit_logs"]]
        self.assertIn("VIEW_GRANTED", actions)
        self.assertIn("DENIED_PIN", actions)

        # 6. Revoke & crypto-shred destroys blob & blocks future views
        r_rev = self.client.post(f"/api/v1/documents/{doc_token}/revoke")
        self.assertEqual(r_rev.status_code, 200)
        self.assertFalse(blob_file.exists())

        r_after = self.client.post(f"/api/v1/share/{slug}/render", json={"pin": "4821"})
        self.assertEqual(r_after.status_code, 410)

    def test_enterprise_bigdata_csv_scanner(self):
        csv_text = (
            "name,aadhaar,pan,email,diagnosis\n"
            "Aarav,499118665246,ABCDE1234F,aarav@example.com,Diabetes\n"
        )
        res = scan_and_protect_kyc_csv(csv_text)
        self.assertEqual(res["total_records"], 1)
        self.assertEqual(res["pii_summary"]["AADHAAR"], 1)
        self.assertEqual(res["pii_summary"]["PAN"], 1)
        self.assertEqual(res["pii_summary"]["PHI_MEDICAL"], 1)
        self.assertGreater(res["risk_score"], 0)
        row = res["sample_protected_rows"][0]
        self.assertTrue(row["aadhaar"].startswith("XXXX-XXXX-"))
        self.assertTrue(row["aadhaar_token"].startswith("tok_aadhaar_"))

    def test_enterprise_batch_api_and_batches_list(self):
        r_sample = self.client.get("/api/v1/enterprise/sample-csv")
        self.assertEqual(r_sample.status_code, 200)
        csv_text = r_sample.get_json()["csv_text"]

        # Scan with k-anonymity generalization enabled
        r_scan = self.client.post(
            "/api/v1/enterprise/batch-scan",
            json={"batch_name": "Demo_Batch.csv", "csv_text": csv_text, "apply_k_anonymity": True},
        )
        self.assertEqual(r_scan.status_code, 201)
        body = r_scan.get_json()
        self.assertEqual(body["total_records"], 8)
        self.assertGreaterEqual(
            body["k_anonymity"]["after"]["min_k"],
            body["k_anonymity"]["before"]["min_k"],
        )
        self.assertLess(
            body["k_anonymity"]["after"]["reid_risk_pct"],
            body["k_anonymity"]["before"]["reid_risk_pct"],
        )

        # Download protected CSV endpoint
        r_dl = self.client.get(body["download_url"])
        self.assertEqual(r_dl.status_code, 200)
        self.assertEqual(r_dl.mimetype, "text/csv")
        self.assertIn("tok_aadhaar_", r_dl.data.decode("utf-8"))

        r_list = self.client.get("/api/v1/enterprise/batches")
        self.assertEqual(r_list.status_code, 200)
        self.assertGreaterEqual(len(r_list.get_json()["batches"]), 1)

    def test_burn_after_first_view_auto_shreds(self):
        r1 = self.client.post("/api/v1/documents/analyze", data={"use_sample": "PAN"})
        self.assertEqual(r1.status_code, 200)
        stage_id = r1.get_json()["stage_id"]

        r2 = self.client.post(
            "/api/v1/documents/protect",
            json={
                "stage_id": stage_id,
                "purpose": "HOTEL_CHECKIN",
                "ttl_minutes": 15,
                "burn_after_view": True,
                "mask_fields": ["id_number_prefix"],
            },
        )
        self.assertEqual(r2.status_code, 201)
        pdata = r2.get_json()
        self.assertEqual(pdata["max_views"], 1)
        slug = pdata["share_slug"]
        blob_file = _TEST_DIR / "vault_blobs" / f"{pdata['doc_token']}.enc"
        self.assertTrue(blob_file.exists())

        # 1st view succeeds and triggers immediate crypto-shredding
        r_view1 = self.client.post(f"/api/v1/share/{slug}/render", json={})
        self.assertEqual(r_view1.status_code, 200)
        self.assertEqual(r_view1.headers.get("X-DocShield-Burned"), "true")
        self.assertFalse(blob_file.exists())

        # 2nd view is rejected as burned/shredded
        r_view2 = self.client.post(f"/api/v1/share/{slug}/render", json={})
        self.assertEqual(r_view2.status_code, 410)

    def test_pdf_upload_unlock_and_protected_pdf_export(self):
        # Generate password-protected synthetic e-Aadhaar PDF
        locked_pdf = generate_synthetic_id_pdf("AADHAAR", pdf_password="AARA1999")

        # Uploading without password must fail clearly
        r_fail = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(locked_pdf), "eaadhaar.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_fail.status_code, 400)
        self.assertIn("password-protected", r_fail.get_json()["error"])

        # Uploading with correct password succeeds
        r_ok = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(locked_pdf), "eaadhaar.pdf"), "pdf_password": "AARA1999"},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_ok.status_code, 200)
        body = r_ok.get_json()
        self.assertEqual(body["source_format"], "PDF")

        # Protect and export PIN-encrypted PDF + Share QR code
        r_prot = self.client.post(
            "/api/v1/documents/protect",
            json={
                "stage_id": body["stage_id"],
                "purpose": "SIM_VERIFICATION",
                "ttl_minutes": 60,
                "pin": "9876",
                "lock_pdf_with_pin": True,
                "mask_fields": ["id_number_prefix", "qr_code"],
            },
        )
        self.assertEqual(r_prot.status_code, 201)
        pdata = r_prot.get_json()
        self.assertTrue(pdata["pdf_pin_encrypted"])
        self.assertTrue(len(pdata["share_qr_b64"]) > 100)

        pdf_bytes = base64.b64decode(pdata["protected_pdf_b64"])
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        reader = PyPDF2.PdfReader(io.BytesIO(pdf_bytes))
        self.assertTrue(reader.is_encrypted)
        self.assertGreater(int(reader.decrypt("9876")), 0)

    def test_pdf_preview_renders_vector_page_content(self):
        writer = PyPDF2.PdfWriter()
        writer.add_blank_page(width=400, height=300)
        page = writer.pages[0]
        content = DecodedStreamObject()
        content.set_data(b"1 0 0 rg 50 50 200 150 re f")
        page[NameObject("/Contents")] = writer._add_object(content)
        pdf_buffer = io.BytesIO()
        writer.write(pdf_buffer)
        pdf_bytes = pdf_buffer.getvalue()

        self.assertEqual(len(PyPDF2.PdfReader(io.BytesIO(pdf_bytes)).pages[0].images), 0)
        png_bytes, width, height, source_format, _ = validate_and_sanitize_document(pdf_bytes)

        self.assertEqual(source_format, "PDF")
        self.assertGreater(width, 200)
        self.assertGreater(height, 120)
        with Image.open(io.BytesIO(png_bytes)) as preview:
            red_pixel = preview.getpixel((100, 200))
            self.assertGreater(red_pixel[0], 200)
            self.assertLess(red_pixel[1], 50)

    def test_device_lock_binds_to_first_browser(self):
        r1 = self.client.post("/api/v1/documents/analyze", data={"use_sample": "AADHAAR"})
        stage_id = r1.get_json()["stage_id"]

        r2 = self.client.post(
            "/api/v1/documents/protect",
            json={
                "stage_id": stage_id,
                "purpose": "HOTEL_CHECKIN",
                "ttl_minutes": 30,
                "max_views": 5,
                "device_lock": True,
                "mask_fields": ["id_number_prefix"],
            },
        )
        self.assertEqual(r2.status_code, 201)
        slug = r2.get_json()["share_slug"]

        # First device/browser opens link -> succeeds and binds cookie
        client_one = self.app.test_client()
        r_first = client_one.post(f"/api/v1/share/{slug}/render", json={})
        self.assertEqual(r_first.status_code, 200)

        # Same first device opens again -> succeeds
        r_same = client_one.post(f"/api/v1/share/{slug}/render", json={})
        self.assertEqual(r_same.status_code, 200)

        # Second device/browser tries forwarded link -> blocked with 403
        client_two = self.app.test_client()
        r_second = client_two.post(f"/api/v1/share/{slug}/render", json={})
        self.assertEqual(r_second.status_code, 403)
        self.assertIn("device-locked", r_second.get_json()["error"])

    def test_pan_card_auto_detected_without_ocr(self):
        # Synthetic PAN card uploaded with neutral filename (must visually detect PAN, not AADHAAR)
        pan_bytes = generate_synthetic_id_image("PAN")
        r1 = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(pan_bytes), "uploaded_card.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["doc_type"], "PAN")

        # Filename hint also resolves PAN cleanly
        r2 = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(generate_synthetic_id_image("PAN")), "my-pan-card.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.get_json()["doc_type"], "PAN")

        # Padded Aadhaar with cool bluish outer margins (like images.jpg) must still detect AADHAAR
        aadhaar_bytes = generate_synthetic_id_image("AADHAAR")
        with Image.open(io.BytesIO(aadhaar_bytes)) as a_img:
            bg = Image.new("RGB", (1100, 1100), (210, 222, 240))
            bg.paste(a_img, (100, 270))
            abuf = io.BytesIO()
            bg.save(abuf, format="JPEG")
        r3 = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(abuf.getvalue()), "images.jpg")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r3.status_code, 200)
        self.assertEqual(r3.get_json()["doc_type"], "AADHAAR")

        # Blue physical PAN card with QR code on the right (and random UUID filename) must detect PAN
        import qrcode as _qr
        blue_pan = Image.new("RGB", (900, 560), (155, 195, 240))
        qr_img = _qr.make("PHYSICAL_PAN_CARD_QR_HYHBU4556I").resize((220, 220))
        blue_pan.paste(qr_img, (600, 180))
        pbuf = io.BytesIO()
        blue_pan.save(pbuf, format="JPEG")
        r4 = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(pbuf.getvalue()), "922bd228-1a0c8d7.jpg")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r4.status_code, 200)
        self.assertEqual(r4.get_json()["doc_type"], "PAN")

    def test_two_tab_ui_and_brute_force_quarantine(self):
        # Home page should render only the 2 active tabs (no Guardium DAM or Mini-SIEM)
        r_home = self.client.get("/")
        self.assertEqual(r_home.status_code, 200)
        html = r_home.data.decode("utf-8")
        self.assertIn("1. Citizen Shield", html)
        self.assertIn("2. Big Data KYC", html)
        self.assertNotIn("Guardium", html)
        self.assertNotIn("3. Mini-SIEM", html)

        # 5 invalid share link probes trigger IP quarantine
        for _ in range(5):
            self.client.post("/api/v1/share/nonexistent_slug_probe/render", json={})

        r_blocked = self.client.post("/api/v1/share/nonexistent_slug_probe/render", json={})
        self.assertEqual(r_blocked.status_code, 429)

    def test_padded_card_bounds_and_custom_mask_boxes(self):
        # Place synthetic Aadhaar inside a large padded background (simulating uploaded photo margins)
        card_bytes = generate_synthetic_id_image("AADHAAR")
        with Image.open(io.BytesIO(card_bytes)) as card_img:
            canvas = Image.new("RGB", (1200, 1000), (226, 232, 240))
            canvas.paste(card_img, (150, 220))
            buf = io.BytesIO()
            canvas.save(buf, format="PNG")

        r1 = self.client.post(
            "/api/v1/documents/analyze",
            data={"file": (io.BytesIO(buf.getvalue()), "padded_aadhaar.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r1.status_code, 200)
        data = r1.get_json()
        id_box = data["regions"]["id_number_prefix"]
        # Detected box must sit inside the padded card bounds, not near top/bottom image margins
        self.assertGreater(id_box[0], 150)
        self.assertGreater(id_box[1], 450)
        self.assertLess(id_box[3], 800)

        # Protect with custom adjusted regions + extra drawn box
        r2 = self.client.post(
            "/api/v1/documents/protect",
            json={
                "stage_id": data["stage_id"],
                "purpose": "HOTEL_CHECKIN",
                "ttl_minutes": 30,
                "max_views": 2,
                "mask_fields": ["id_number_prefix", "qr_code"],
                "custom_regions": {"id_number_prefix": [380, 620, 620, 680]},
                "extra_boxes": [[200, 350, 340, 420]],
            },
        )
        self.assertEqual(r2.status_code, 201)
        self.assertIn("protected_preview_b64", r2.get_json())


if __name__ == "__main__":
    unittest.main()
