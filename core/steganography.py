"""Módulo 2B: Esteganografía LSB (Least Significant Bit) — detección, extracción, inserción y plano de bits."""

from __future__ import annotations

import io
import math
import struct
import zlib
from dataclasses import dataclass

import numpy as np
from PIL import Image


# Cabecera estructurada de ImgX-Ray: 4 bytes firma + 4 bytes longitud + 4 bytes CRC32 = 12 bytes
LSB_MAGIC = b"IXR1"
LSB_HEADER_SIZE = 12
GENERIC_DELIMITERS = (b"<<<END>>>", b"#####", b"==END==", b"EOF_LSB")


@dataclass
class LSBExtractResult:
    """Resultado de la detección y extracción de mensajes ocultos por LSB."""

    found: bool
    message: str | None
    method: str
    payload_bytes_len: int
    max_capacity_bytes: int
    lsb_ones_ratio_rgb: tuple[float, float, float]
    confidence: str
    notes: str


@dataclass
class LSBEmbedResult:
    """Resultado de ocultar un mensaje en una imagen mediante LSB."""

    stego_png_bytes: bytes
    payload_bytes_len: int
    total_bits_embedded: int
    bits_modified: int
    max_capacity_bytes: int
    psnr_db: float


def _load_rgb_and_alpha(raw_bytes: bytes) -> tuple[np.ndarray, np.ndarray | None]:
    """Carga la imagen como matriz RGB uint8 y conserva el canal alfa si existía."""
    with Image.open(io.BytesIO(raw_bytes)) as img:
        if img.mode == "RGBA":
            arr = np.array(img, dtype=np.uint8)
            return arr[:, :, :3].copy(), arr[:, :, 3].copy()
        rgb = img.convert("RGB")
        return np.array(rgb, dtype=np.uint8), None


def calculate_lsb_capacity(width: int, height: int) -> int:
    """Calcula la capacidad máxima útil en bytes para texto UTF-8 usando 1 bit LSB en RGB."""
    total_bits = width * height * 3
    total_bytes = total_bits // 8
    return max(0, total_bytes - LSB_HEADER_SIZE)


def _compute_channel_ones_ratio(rgb: np.ndarray) -> tuple[float, float, float]:
    """Calcula la proporción de bits 1 en el plano LSB por cada canal (R, G, B)."""
    lsb = rgb & 1
    r_ratio = float(np.mean(lsb[:, :, 0]))
    g_ratio = float(np.mean(lsb[:, :, 1]))
    b_ratio = float(np.mean(lsb[:, :, 2]))
    return (round(r_ratio, 4), round(g_ratio, 4), round(b_ratio, 4))


def generate_lsb_bitplane_image(raw_bytes: bytes) -> bytes:
    """Genera una imagen PNG amplificando el plano de bits menos significativos (0 -> 0, 1 -> 255)."""
    rgb, _ = _load_rgb_and_alpha(raw_bytes)
    bitplane = ((rgb & 1) * 255).astype(np.uint8)
    out = io.BytesIO()
    Image.fromarray(bitplane).save(out, format="PNG")
    return out.getvalue()


def embed_lsb_message(raw_bytes: bytes, message: str) -> LSBEmbedResult:
    """Oculta un mensaje UTF-8 en los bits menos significativos (LSB) de los canales RGB."""
    if not message:
        raise ValueError("El mensaje secreto no puede estar vacío.")

    rgb, alpha = _load_rgb_and_alpha(raw_bytes)
    height, width, _ = rgb.shape
    max_capacity = calculate_lsb_capacity(width, height)

    payload = message.encode("utf-8")
    if len(payload) > max_capacity:
        raise ValueError(
            f"El mensaje ({len(payload)} bytes) excede la capacidad máxima de la imagen ({max_capacity} bytes)."
        )

    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = LSB_MAGIC + struct.pack(">II", len(payload), crc)
    packet = header + payload

    bits = np.unpackbits(np.frombuffer(packet, dtype=np.uint8))
    total_bits = int(bits.size)

    flat_orig = rgb.reshape(-1)
    flat_stego = flat_orig.copy()
    flat_stego[:total_bits] = (flat_stego[:total_bits] & 0xFE) | bits

    bits_modified = int(np.count_nonzero(flat_stego[:total_bits] != flat_orig[:total_bits]))
    stego_rgb = flat_stego.reshape(rgb.shape)

    # Cálculo de PSNR (Peak Signal-to-Noise Ratio)
    mse = float(np.mean((rgb.astype(np.float64) - stego_rgb.astype(np.float64)) ** 2))
    psnr = float("inf") if mse == 0.0 else round(10.0 * math.log10((255.0 ** 2) / mse), 2)

    if alpha is not None:
        stego_arr = np.dstack((stego_rgb, alpha))
        stego_img = Image.fromarray(stego_arr)
    else:
        stego_img = Image.fromarray(stego_rgb)

    out = io.BytesIO()
    stego_img.save(out, format="PNG", optimize=True)

    return LSBEmbedResult(
        stego_png_bytes=out.getvalue(),
        payload_bytes_len=len(payload),
        total_bits_embedded=total_bits,
        bits_modified=bits_modified,
        max_capacity_bytes=max_capacity,
        psnr_db=psnr,
    )


def _try_generic_lsb_detection(lsbs: np.ndarray) -> tuple[str | None, str]:
    """Busca mensajes LSB genéricos sin cabecera IXR1 (delimitadores comunes o cadenas ASCII/UTF-8)."""
    scan_bytes = min(lsbs.size // 8, 8192)
    if scan_bytes < 12:
        return None, ""

    raw_stream = np.packbits(lsbs[: scan_bytes * 8]).tobytes()

    # 1) Búsqueda por delimitadores de texto habituales en herramientas LSB
    for delim in GENERIC_DELIMITERS:
        idx = raw_stream.find(delim)
        if idx >= 4:
            candidate = raw_stream[:idx]
            try:
                text = candidate.decode("utf-8")
                printable_ratio = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t") / max(len(text), 1)
                if printable_ratio >= 0.90:
                    return text, f"LSB genérico con delimitador ({delim.decode('ascii')})"
            except UnicodeDecodeError:
                pass

    # 2) Cadena terminada en nulo con prefijo estrictamente imprimible (>= 14 caracteres)
    null_idx = raw_stream.find(b"\x00")
    if 14 <= null_idx <= 4096:
        candidate = raw_stream[:null_idx]
        try:
            text = candidate.decode("utf-8")
            if all((32 <= ord(ch) <= 126) or ch in "\n\r\táéíóúÁÉÍÓÚñÑ¿¡" for ch in text):
                return text, "LSB genérico (cadena terminada en byte nulo)"
        except UnicodeDecodeError:
            pass

    return None, ""


def detect_and_extract_lsb(raw_bytes: bytes) -> LSBExtractResult:
    """Detecta y extrae mensajes de texto ocultos en el plano LSB de una imagen."""
    rgb, _ = _load_rgb_and_alpha(raw_bytes)
    height, width, _ = rgb.shape
    max_capacity = calculate_lsb_capacity(width, height)
    ratios = _compute_channel_ones_ratio(rgb)

    lsbs = (rgb.reshape(-1) & 1).astype(np.uint8)

    # 1) Verificación prioritaria de cabecera estructurada IXR1 + CRC32
    if lsbs.size >= LSB_HEADER_SIZE * 8:
        header_bytes = np.packbits(lsbs[: LSB_HEADER_SIZE * 8]).tobytes()
        if header_bytes[:4] == LSB_MAGIC:
            payload_len, expected_crc = struct.unpack(">II", header_bytes[4:12])
            needed_bits = (LSB_HEADER_SIZE + payload_len) * 8
            if 0 < payload_len <= max_capacity and needed_bits <= lsbs.size:
                payload_bits = lsbs[LSB_HEADER_SIZE * 8 : needed_bits]
                payload_bytes = np.packbits(payload_bits).tobytes()
                actual_crc = zlib.crc32(payload_bytes) & 0xFFFFFFFF
                if actual_crc == expected_crc:
                    message = payload_bytes.decode("utf-8", errors="replace")
                    return LSBExtractResult(
                        found=True,
                        message=message,
                        method="ImgX-Ray LSB (Cabecera IXR1 + CRC32 verificado)",
                        payload_bytes_len=payload_len,
                        max_capacity_bytes=max_capacity,
                        lsb_ones_ratio_rgb=ratios,
                        confidence="Alta (100% verificado por CRC32)",
                        notes="Se extrajo un payload LSB íntegro y verificado criptográficamente mediante suma de comprobación CRC32.",
                    )

    # 2) Heurística para mensajes LSB genéricos sin cabecera propietaria
    generic_msg, generic_method = _try_generic_lsb_detection(lsbs)
    if generic_msg is not None:
        return LSBExtractResult(
            found=True,
            message=generic_msg,
            method=generic_method,
            payload_bytes_len=len(generic_msg.encode("utf-8")),
            max_capacity_bytes=max_capacity,
            lsb_ones_ratio_rgb=ratios,
            confidence="Media-Alta (heurística de texto legible)",
            notes="Se detectó texto legible al inicio del flujo LSB utilizando un formato genérico.",
        )

    return LSBExtractResult(
        found=False,
        message=None,
        method="Ninguno",
        payload_bytes_len=0,
        max_capacity_bytes=max_capacity,
        lsb_ones_ratio_rgb=ratios,
        confidence="Sin hallazgos",
        notes="No se detectó ningún mensaje de texto oculto mediante esteganografía LSB en los canales RGB.",
    )
