"""Pruebas automatizadas completas para ImgX-Ray DFIR & DLP."""

from __future__ import annotations

import io
import json
import unittest
import zipfile

from PIL import Image, PngImagePlugin

from core.batch_processor import process_image_batch
from core.exif_analyzer import analyze_exif
from core.forensics import analyze_trailing_data
from core.reporting import build_forensic_report_html, build_forensic_report_json
from core.sanitizer import sanitize_image
from core.steganography import (
    detect_and_extract_lsb,
    embed_lsb_message,
    generate_lsb_bitplane_image,
)
from core.steganalysis import compute_ela, extract_rgb_bit_planes
from core.threat_hunting import analyze_threat_hunting, calculate_shannon_entropy
from generar_pruebas import (
    LA_PAZ_LAT,
    LA_PAZ_LON,
    SECRET_LSB_MESSAGE,
    generate_all_samples,
)


class TestImgXRayDFIRSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.exif_path, cls.lsb_path, cls.polyglot_path = generate_all_samples()
        cls.exif_bytes = cls.exif_path.read_bytes()
        cls.lsb_bytes = cls.lsb_path.read_bytes()
        cls.polyglot_bytes = cls.polyglot_path.read_bytes()

    def test_module1_exif_gps_and_hashes(self) -> None:
        res = analyze_exif(self.exif_bytes)
        self.assertEqual(res.image_format, "JPEG")
        self.assertEqual(len(res.md5), 32)
        self.assertEqual(len(res.sha256), 64)
        self.assertIn("Samsung", res.device_display)
        self.assertIn("Galaxy S24 Ultra", res.device_display)
        self.assertIsNotNone(res.capture_date)
        self.assertIsNotNone(res.software)
        self.assertIsNotNone(res.gps)
        assert res.gps is not None
        self.assertAlmostEqual(res.gps.latitude, LA_PAZ_LAT, places=3)
        self.assertAlmostEqual(res.gps.longitude, LA_PAZ_LON, places=3)
        self.assertEqual(res.risk_level, "Alto")

    def test_module2_trailing_data_and_polyglot_sample(self) -> None:
        clean_jpg = analyze_trailing_data(self.exif_bytes)
        self.assertFalse(clean_jpg.has_trailing_data)

        clean_png = analyze_trailing_data(self.lsb_bytes)
        self.assertFalse(clean_png.has_trailing_data)

        poly_eof = analyze_trailing_data(self.polyglot_bytes)
        self.assertTrue(poly_eof.has_trailing_data)
        self.assertGreater(poly_eof.trailing_size, 4000)
        self.assertTrue(any("ZIP" in sig for sig in poly_eof.detected_signatures))

    def test_module2_lsb_sample_and_roundtrip(self) -> None:
        extracted = detect_and_extract_lsb(self.lsb_bytes)
        self.assertTrue(extracted.found)
        self.assertEqual(extracted.message, SECRET_LSB_MESSAGE)

        img = Image.new("RGB", (320, 240), (30, 60, 90))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        custom_msg = "¡Alerta DFIR! Ñandú en La Paz: código #9981."
        embedded = embed_lsb_message(buf.getvalue(), custom_msg)
        self.assertGreater(embedded.psnr_db, 40.0)

        verified = detect_and_extract_lsb(embedded.stego_png_bytes)
        self.assertTrue(verified.found)
        self.assertEqual(verified.message, custom_msg)

        bitplane_bytes = generate_lsb_bitplane_image(embedded.stego_png_bytes)
        self.assertTrue(bitplane_bytes.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_threat_hunting_magic_entropy_iocs_and_deep_metadata(self) -> None:
        # 1) Verificación en muestra políglota (ZIP + IOCs + XMP + Entropía Post-EOF > 7.5)
        th = analyze_threat_hunting(self.polyglot_bytes, self.polyglot_path.name)
        self.assertTrue(th.magic.is_match)
        self.assertFalse(th.magic.is_spoofed)
        self.assertEqual(th.magic.detected_format, "JPEG")
        self.assertIsNotNone(th.entropy.trailing_entropy)
        assert th.entropy.trailing_entropy is not None
        self.assertGreater(th.entropy.trailing_entropy, 7.5)
        self.assertTrue(th.entropy.suspicious_high_entropy)
        self.assertGreaterEqual(len(th.polyglots), 1)
        self.assertGreaterEqual(len(th.iocs), 4)
        self.assertEqual(th.threat_level, "Crítico")
        self.assertTrue(th.deep_metadata.has_xmp)
        self.assertTrue(len(th.deep_metadata.ai_traces) >= 1)
        self.assertTrue(any("Photoshop" in s for s in th.deep_metadata.editing_traces))

        # 2) Verificación de archivo suplantado (bytes PNG renombrados a .jpg)
        spoofed = analyze_threat_hunting(self.lsb_bytes, "falso_documento.jpg")
        self.assertTrue(spoofed.magic.is_spoofed)
        self.assertEqual(spoofed.magic.detected_format, "PNG")
        self.assertEqual(spoofed.magic.declared_extension, ".jpg")

        # 3) Entropía de Shannon en buffer uniforme vs aleatorio
        self.assertEqual(calculate_shannon_entropy(b"\x00" * 1024), 0.0)

        # 4) Chunks PNG tEXt con rastros de Stable Diffusion (IA)
        png_img = Image.new("RGB", (64, 64), (10, 20, 30))
        meta = PngImagePlugin.PngInfo()
        meta.add_text("parameters", "cyberpunk skyline\nNegative prompt: blurry\nSteps: 25, CFG scale: 7.5, Stable Diffusion")
        png_buf = io.BytesIO()
        png_img.save(png_buf, format="PNG", pnginfo=meta)
        th_png = analyze_threat_hunting(png_buf.getvalue(), "ia_demo.png")
        self.assertIn("tEXt:parameters", th_png.deep_metadata.png_text_chunks)
        self.assertTrue(any("Stable Diffusion" in t for t in th_png.deep_metadata.ai_traces))

    def test_steganalysis_ela_and_bit_planes(self) -> None:
        ela = compute_ela(self.exif_bytes, jpeg_quality=90)
        self.assertTrue(ela.ela_png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(ela.jpeg_quality, 90)
        self.assertGreaterEqual(ela.max_error, 0)

        bp = extract_rgb_bit_planes(self.lsb_bytes, bit_index=0)
        self.assertEqual(bp.bit_index, 0)
        for img_bytes in (bp.red_png_bytes, bp.green_png_bytes, bp.blue_png_bytes, bp.combined_rgb_png_bytes):
            self.assertTrue(img_bytes.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_sanitizer_custody_and_reports(self) -> None:
        san = sanitize_image(self.polyglot_bytes, self.polyglot_path.name)
        self.assertEqual(san.after_exif.exif_tag_count, 0)
        self.assertEqual(san.after_trailing.trailing_size, 0)
        self.assertEqual(len(san.before_exif.md5), 32)
        self.assertEqual(len(san.after_exif.md5), 32)
        self.assertNotEqual(san.before_exif.sha256, san.after_exif.sha256)

        eof = analyze_trailing_data(self.polyglot_bytes)
        lsb = detect_and_extract_lsb(self.polyglot_bytes)
        th = analyze_threat_hunting(self.polyglot_bytes, self.polyglot_path.name, trailing=eof)
        ela = compute_ela(self.polyglot_bytes, jpeg_quality=90)

        rep_json_str = build_forensic_report_json(
            filename=self.polyglot_path.name,
            exif=san.before_exif,
            eof=eof,
            lsb=lsb,
            threat=th,
            ela=ela,
            sanitized=san,
        )
        rep_data = json.loads(rep_json_str)
        self.assertEqual(rep_data["cadena_de_custodia"]["original"]["md5"], san.before_exif.md5)
        self.assertEqual(rep_data["cadena_de_custodia"]["sanitizada"]["sha256"], san.after_exif.sha256)

        rep_html = build_forensic_report_html(
            filename=self.polyglot_path.name,
            exif=san.before_exif,
            eof=eof,
            lsb=lsb,
            threat=th,
            ela=ela,
            sanitized=san,
        )
        self.assertIn("<!DOCTYPE html>", rep_html)
        self.assertIn(san.before_exif.md5, rep_html)
        self.assertIn(san.after_exif.sha256, rep_html)

    def test_batch_mode_zip_and_consolidated_reports(self) -> None:
        batch = process_image_batch(
            [
                (self.exif_path.name, self.exif_bytes),
                (self.lsb_path.name, self.lsb_bytes),
                (self.polyglot_path.name, self.polyglot_bytes),
                ("renombrada_falsa.jpg", self.lsb_bytes),
            ]
        )
        self.assertEqual(len(batch.items), 4)
        self.assertTrue(all(it.status == "OK" for it in batch.items))
        self.assertFalse(batch.items[3].magic_ok)

        with zipfile.ZipFile(io.BytesIO(batch.zip_bytes), mode="r") as zf:
            names = set(zf.namelist())
            self.assertIn("reporte_consolidado.json", names)
            self.assertIn("reporte_consolidado.csv", names)
            sanitized_entries = [n for n in names if n.startswith("imagenes_sanitizadas/")]
            self.assertEqual(len(sanitized_entries), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
