"""Módulo DFIR: Esteganálisis Avanzado y Detección de Manipulación (ELA y Bit-Plane Slicing)."""

from __future__ import annotations

import io
from dataclasses import dataclass

import numpy as np
from PIL import Image


@dataclass
class ELAResult:
    """Resultado del Error Level Analysis (ELA) para detección de manipulación."""

    ela_png_bytes: bytes
    jpeg_quality: int
    scale_factor: float
    mean_error: float
    max_error: int
    std_error: float
    high_error_pct: float
    interpretation: str


@dataclass
class BitPlaneSlicingResult:
    """Visualizaciones individuales de planos de bits para los canales R, G, B y RGB combinado."""

    bit_index: int
    red_png_bytes: bytes
    green_png_bytes: bytes
    blue_png_bytes: bytes
    combined_rgb_png_bytes: bytes
    ones_ratio_rgb: tuple[float, float, float]
    transition_rate_rgb: tuple[float, float, float]


def _arr_to_png_bytes(arr: np.ndarray) -> bytes:
    """Serializa una matriz uint8 (2D o 3D RGB) a bytes PNG."""
    out = io.BytesIO()
    Image.fromarray(arr).save(out, format="PNG")
    return out.getvalue()


def compute_ela(raw_bytes: bytes, jpeg_quality: int = 90, amplification: float | None = None) -> ELAResult:
    """Realiza Error Level Analysis (ELA) recomprimiendo a JPEG (90% por defecto) y amplificando diferencias."""
    with Image.open(io.BytesIO(raw_bytes)) as img:
        orig_rgb = img.convert("RGB")
        orig_arr = np.array(orig_rgb, dtype=np.int16)

        recomp_buf = io.BytesIO()
        orig_rgb.save(recomp_buf, format="JPEG", quality=jpeg_quality)
        recomp_buf.seek(0)
        with Image.open(recomp_buf) as recomp_img:
            recomp_arr = np.array(recomp_img.convert("RGB"), dtype=np.int16)

    diff = np.abs(orig_arr - recomp_arr).astype(np.float32)
    max_err = int(np.max(diff))
    mean_err = float(np.mean(diff))
    std_err = float(np.std(diff))

    # Porcentaje de píxeles con diferencia destacada (> 15 niveles sobre 255)
    pixel_max_diff = np.max(diff, axis=2)
    high_err_pct = float(np.mean(pixel_max_diff > 15.0) * 100.0)

    if amplification is not None and amplification > 0:
        scale = float(amplification)
    else:
        scale = 255.0 / max(max_err, 1)
        scale = min(scale, 35.0)

    ela_vis = np.clip(diff * scale, 0, 255).astype(np.uint8)
    ela_png = _arr_to_png_bytes(ela_vis)

    if max_err <= 2:
        interpretation = (
            "Diferencia casi nula: la imagen probablemente ya fue comprimida recientemente con calidad similar o es sintética uniforme."
        )
    elif high_err_pct >= 10.0 and std_err >= 5.0:
        interpretation = (
            "Se observan regiones con alta varianza de error. Inspecciona áreas brillantes aisladas (rostros, textos u objetos) que contrasten con el fondo, pues pueden sugerir edición o pegado (splicing)."
        )
    elif std_err >= 3.0:
        interpretation = (
            "Variación moderada en bordes y texturas. En imágenes sin manipular, los bordes de alto contraste brillan de forma coherente en toda la escena; busca bloques rectangulares o contornos inconsistentes."
        )
    else:
        interpretation = (
            "Distribución de error homogénea en toda la imagen, sin anomalías bruscas evidentes de recompresión localizada."
        )

    return ELAResult(
        ela_png_bytes=ela_png,
        jpeg_quality=jpeg_quality,
        scale_factor=round(scale, 2),
        mean_error=round(mean_err, 3),
        max_error=max_err,
        std_error=round(std_err, 3),
        high_error_pct=round(high_err_pct, 2),
        interpretation=interpretation,
    )


def extract_rgb_bit_planes(raw_bytes: bytes, bit_index: int = 0) -> BitPlaneSlicingResult:
    """Extrae el plano de bit seleccionado (0=LSB por defecto) por separado para los canales R, G y B."""
    if not (0 <= bit_index <= 7):
        raise ValueError("bit_index debe estar entre 0 (LSB) y 7 (MSB).")

    with Image.open(io.BytesIO(raw_bytes)) as img:
        rgb = np.array(img.convert("RGB"), dtype=np.uint8)

    planes = ((rgb >> bit_index) & 1).astype(np.uint8)

    r_plane = planes[:, :, 0]
    g_plane = planes[:, :, 1]
    b_plane = planes[:, :, 2]

    # Visualizaciones de alto contraste (0 -> 0, 1 -> 255)
    red_png = _arr_to_png_bytes((r_plane * 255).astype(np.uint8))
    green_png = _arr_to_png_bytes((g_plane * 255).astype(np.uint8))
    blue_png = _arr_to_png_bytes((b_plane * 255).astype(np.uint8))
    combined_png = _arr_to_png_bytes((planes * 255).astype(np.uint8))

    ones_ratio = (
        round(float(np.mean(r_plane)), 4),
        round(float(np.mean(g_plane)), 4),
        round(float(np.mean(b_plane)), 4),
    )

    def _horizontal_transition_rate(plane_2d: np.ndarray) -> float:
        if plane_2d.shape[1] < 2:
            return 0.0
        return round(float(np.mean(plane_2d[:, 1:] != plane_2d[:, :-1])), 4)

    transitions = (
        _horizontal_transition_rate(r_plane),
        _horizontal_transition_rate(g_plane),
        _horizontal_transition_rate(b_plane),
    )

    return BitPlaneSlicingResult(
        bit_index=bit_index,
        red_png_bytes=red_png,
        green_png_bytes=green_png,
        blue_png_bytes=blue_png,
        combined_rgb_png_bytes=combined_png,
        ones_ratio_rgb=ones_ratio,
        transition_rate_rgb=transitions,
    )
