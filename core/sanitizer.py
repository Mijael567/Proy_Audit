"""Módulo 3: Sanitizador de privacidad — eliminación completa de metadatos EXIF/GPS y datos post-EOF."""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from PIL import Image, ImageOps

from core.exif_analyzer import ExifAnalysisResult, analyze_exif
from core.forensics import TrailingDataResult, analyze_trailing_data


@dataclass
class SanitizationResult:
    """Resultado completo de la sanitización con comparativa verificada antes/después."""

    clean_bytes: bytes
    output_filename: str
    mime_type: str
    before_exif: ExifAnalysisResult
    after_exif: ExifAnalysisResult
    before_trailing: TrailingDataResult
    after_trailing: TrailingDataResult

    @property
    def size_diff_bytes(self) -> int:
        return self.before_exif.file_size_bytes - self.after_exif.file_size_bytes

    @property
    def size_diff_percent(self) -> float:
        before = self.before_exif.file_size_bytes
        if before == 0:
            return 0.0
        return round((self.size_diff_bytes / before) * 100.0, 2)


def sanitize_image(raw_bytes: bytes, original_filename: str) -> SanitizationResult:
    """Elimina EXIF, GPS, comentarios, chunks textuales y datos anexados post-EOF."""
    before_exif = analyze_exif(raw_bytes)
    before_trailing = analyze_trailing_data(raw_bytes)

    with Image.open(io.BytesIO(raw_bytes)) as img:
        orig_format = (img.format or "PNG").upper()
        # Preservar la orientación visual antes de descartar la etiqueta EXIF Orientation
        transposed = ImageOps.exif_transpose(img)

        if orig_format in ("JPEG", "JPG"):
            save_format = "JPEG"
            mime_type = "image/jpeg"
            ext = ".jpg"
            if transposed.mode not in ("RGB", "L"):
                transposed = transposed.convert("RGB")
            # Reconstruir la imagen desde la matriz pura de píxeles descarta todo metadato/perfil/comentario
            clean_img = Image.fromarray(np.array(transposed))
            out = io.BytesIO()
            clean_img.save(out, format="JPEG", quality=95, optimize=True)
        else:
            save_format = "PNG"
            mime_type = "image/png"
            ext = ".png"
            if transposed.mode not in ("RGB", "RGBA", "L", "LA"):
                transposed = transposed.convert("RGBA" if "A" in transposed.mode else "RGB")
            clean_img = Image.fromarray(np.array(transposed))
            out = io.BytesIO()
            clean_img.save(out, format=save_format, optimize=True)

    clean_bytes = out.getvalue()
    stem = Path(original_filename).stem or "imagen"
    output_filename = f"{stem}_sanitizada{ext}"

    after_exif = analyze_exif(clean_bytes)
    after_trailing = analyze_trailing_data(clean_bytes)

    return SanitizationResult(
        clean_bytes=clean_bytes,
        output_filename=output_filename,
        mime_type=mime_type,
        before_exif=before_exif,
        after_exif=after_exif,
        before_trailing=before_trailing,
        after_trailing=after_trailing,
    )
