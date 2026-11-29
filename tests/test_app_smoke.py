"""Prueba de humo (smoke test) para verificar que la suite DFIR & DLP en Streamlit levanta sin errores."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest


class TestStreamlitAppSmoke(unittest.TestCase):
    def test_ui_design_rules_minimal_dark(self) -> None:
        app_src = (Path(__file__).resolve().parent.parent / "app.py").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", app_src),
            "No deben existir emojis decorativos en app.py",
        )
        self.assertNotIn("gradient", app_src.lower())
        self.assertNotIn("#00e5ff", app_src.lower())
        self.assertNotIn("#00ffa3", app_src.lower())
        self.assertIn("#0D0E11", app_src)
        self.assertIn("#14161A", app_src)
        self.assertIn("#262930", app_src)

    def test_app_boots_and_exercises_all_modules(self) -> None:
        app_path = str(Path(__file__).resolve().parent.parent / "app.py")
        at = AppTest.from_file(app_path, default_timeout=30)
        at.run()
        self.assertEqual(len(at.exception), 0, f"Excepciones al iniciar: {at.exception}")

        # 1) Muestra 1: EXIF + GPS (La Paz)
        exif_btns = [b for b in at.sidebar.button if "La Paz" in b.label]
        self.assertEqual(len(exif_btns), 1)
        exif_btns[0].click().run()
        self.assertEqual(len(at.exception), 0, f"Excepciones con muestra EXIF+GPS: {at.exception}")

        # 2) Muestra 3: Políglota + IOCs (Threat Hunting, ELA, Bit-Plane, Reportes)
        poly_btns = [b for b in at.sidebar.button if "Políglota" in b.label]
        self.assertEqual(len(poly_btns), 1)
        poly_btns[0].click().run()
        self.assertEqual(len(at.exception), 0, f"Excepciones con muestra Políglota: {at.exception}")

        # 3) Sanitizador y Cadena de Custodia
        san_btns = [b for b in at.button if "Sanitizar imagen" in b.label]
        self.assertEqual(len(san_btns), 1)
        san_btns[0].click().run()
        self.assertEqual(len(at.exception), 0, f"Excepciones en sanitizador: {at.exception}")

        # 4) Muestra 2: Secreto LSB + Laboratorio Demo
        lsb_btns = [b for b in at.sidebar.button if "Secreto LSB" in b.label]
        self.assertEqual(len(lsb_btns), 1)
        lsb_btns[0].click().run()
        self.assertEqual(len(at.exception), 0, f"Excepciones con muestra LSB: {at.exception}")

        demo_btns = [b for b in at.button if "Ocultar mensaje mediante LSB" in b.label]
        self.assertEqual(len(demo_btns), 1)
        demo_btns[0].click().run()
        self.assertEqual(len(at.exception), 0, f"Excepciones en Laboratorio Demo: {at.exception}")

        # 5) Procesamiento por Lotes (Batch Mode Demo)
        batch_btns = [b for b in at.button if "Ejecutar Lote Demo" in b.label]
        self.assertEqual(len(batch_btns), 1)
        batch_btns[0].click().run()
        self.assertEqual(len(at.exception), 0, f"Excepciones en Batch Mode: {at.exception}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
