"""Módulo 2A: Análisis forense de estructura de archivo y datos anexados post-EOF (EOI / IEND)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SOI = b"\xFF\xD8"
JPEG_EOI = b"\xFF\xD9"

KNOWN_SIGNATURES: list[tuple[bytes, str]] = [
    (b"PK\x03\x04", "Archivo ZIP / DOCX / APK comprimido"),
    (b"Rar!\x1a\x07", "Archivo comprimido RAR"),
    (b"7z\xBC\xAF\x27\x1C", "Archivo comprimido 7-Zip"),
    (b"\x1f\x8b\x08", "Flujo comprimido GZIP"),
    (b"%PDF-", "Documento PDF embebido"),
    (b"\xFF\xD8\xFF", "Imagen JPEG concatenada (polyglot)"),
    (b"\x89PNG\r\n\x1a\n", "Imagen PNG concatenada (polyglot)"),
    (b"GIF87a", "Imagen GIF87a embebida"),
    (b"GIF89a", "Imagen GIF89a embebida"),
    (b"MZ", "Posible ejecutable PE/Windows (MZ)"),
    (b"\x7fELF", "Posible binario ejecutable ELF (Linux)"),
    (b"SQLite format 3", "Base de datos SQLite embebida"),
]


@dataclass
class TrailingDataResult:
    """Resultado del análisis de marcador de fin de archivo y datos anexados."""

    file_type: str
    marker_name: str
    eof_offset: int | None
    total_size: int
    trailing_size: int
    has_trailing_data: bool
    trailing_bytes: bytes = b""
    detected_signatures: list[str] = field(default_factory=list)
    ascii_preview: str = ""
    hexdump_preview: str = ""
    structure_notes: list[str] = field(default_factory=list)


def format_hexdump(data: bytes, max_bytes: int = 512, base_offset: int = 0) -> str:
    """Genera un volcado hexadecimal clásico (offset | hex | ASCII)."""
    chunk = data[:max_bytes]
    lines: list[str] = []
    for i in range(0, len(chunk), 16):
        slice_bytes = chunk[i : i + 16]
        hex_part = " ".join(f"{b:02X}" for b in slice_bytes)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in slice_bytes)
        lines.append(f"{base_offset + i:08X}  {hex_part:<47}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} bytes adicionales omitidos en vista previa)")
    return "\n".join(lines)


def _extract_ascii_preview(data: bytes, max_chars: int = 600) -> str:
    """Extrae texto legible de bytes anexados."""
    if not data:
        return ""
    try:
        decoded = data[: max_chars * 2].decode("utf-8", errors="replace")
        cleaned = "".join(ch if (ch.isprintable() or ch in "\n\r\t") else "." for ch in decoded)
        return cleaned[:max_chars]
    except Exception:
        return "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:max_chars])


def _detect_signatures(data: bytes) -> list[str]:
    """Busca firmas mágicas conocidas al inicio o dentro de los datos anexados."""
    found: list[str] = []
    if not data:
        return found
    for magic, label in KNOWN_SIGNATURES:
        idx = data.find(magic)
        if idx != -1:
            pos_desc = "al inicio" if idx == 0 else f"en offset +{idx}"
            found.append(f"{label} ({pos_desc})")
    if not found:
        printable = sum(1 for b in data[:512] if 32 <= b <= 126 or b in (9, 10, 13))
        ratio = printable / max(len(data[:512]), 1)
        if ratio >= 0.80:
            found.append("Texto plano / cadena legible anexada")
        else:
            found.append("Payload binario desconocido o cifrado")
    return found


def _find_jpeg_eoi_offset(data: bytes) -> tuple[int | None, list[str]]:
    """Recorre los segmentos JPEG respetando longitudes para evitar falsos EOI en miniaturas EXIF."""
    notes: list[str] = []
    n = len(data)
    if n < 4 or not data.startswith(JPEG_SOI):
        return None, ["Cabecera JPEG SOI (FF D8) no válida."]

    pos = 2
    segments_seen = 0

    while pos < n:
        # Buscar prefijo 0xFF
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break

        marker = data[pos]
        pos += 1

        # Marcadores sin payload
        if marker == 0xD9:  # EOI
            notes.append(f"Marcador EOI (FF D9) localizado tras {segments_seen} segmentos válidos.")
            return pos, notes
        if marker == 0x00 or marker == 0x01 or (0xD0 <= marker <= 0xD8):
            continue

        # Marcadores con longitud de 2 bytes
        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break
        segments_seen += 1

        if marker == 0xDA:  # SOS (Start of Scan)
            pos += seg_len
            # Recorrer flujo codificado por entropía hasta el siguiente marcador real
            while pos < n:
                if data[pos] != 0xFF:
                    pos += 1
                    continue
                ff_start = pos
                while pos < n and data[pos] == 0xFF:
                    pos += 1
                if pos >= n:
                    break
                next_byte = data[pos]
                if next_byte == 0x00:
                    # Byte stuffing (0xFF literal dentro de los datos de imagen)
                    pos += 1
                    continue
                if 0xD0 <= next_byte <= 0xD7:
                    # Marcador de reinicio RSTm dentro del scan
                    pos += 1
                    continue
                if next_byte == 0xD9:
                    # EOI real encontrado al final del scan
                    eoi_end = pos + 1
                    notes.append(
                        f"Marcador EOI (FF D9) verificado en byte {eoi_end} tras {segments_seen} segmentos."
                    )
                    return eoi_end, notes
                # Otro marcador (p. ej. JPEG progresivo con múltiples scans): retroceder al 0xFF
                pos = ff_start
                break
        else:
            pos += seg_len

    # Fallback si el JPEG está ligeramente truncado o no estándar
    fallback_idx = data.rfind(JPEG_EOI)
    if fallback_idx != -1:
        notes.append("EOI localizado mediante búsqueda inversa (estructura JPEG no estándar).")
        return fallback_idx + 2, notes

    notes.append("No se encontró marcador EOI (FF D9) en el archivo JPEG.")
    return None, notes


def _find_png_iend_offset(data: bytes) -> tuple[int | None, list[str]]:
    """Recorre todos los chunks PNG hasta el chunk IEND y verifica su límite exacto."""
    notes: list[str] = []
    n = len(data)
    if n < 8 or not data.startswith(PNG_SIGNATURE):
        return None, ["Firma PNG no válida."]

    pos = 8
    chunks: list[str] = []

    while pos + 8 <= n:
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type_bytes = data[pos + 4 : pos + 8]
        try:
            chunk_type = chunk_type_bytes.decode("ascii")
        except UnicodeDecodeError:
            chunk_type = repr(chunk_type_bytes)

        chunk_end = pos + 8 + length + 4  # header(8) + data(length) + CRC(4)
        if chunk_end > n:
            notes.append(f"Chunk '{chunk_type}' truncado en offset {pos}.")
            break

        chunks.append(chunk_type)
        pos = chunk_end

        if chunk_type_bytes == b"IEND":
            notes.append(
                f"Chunk IEND verificado en byte {pos} ({len(chunks)} chunks procesados: {', '.join(chunks[:10])}{'...' if len(chunks) > 10 else ''})."
            )
            return pos, notes

    notes.append("No se encontró chunk IEND válido en el archivo PNG.")
    return None, notes


def analyze_trailing_data(raw_bytes: bytes) -> TrailingDataResult:
    """Detecta datos ocultos anexados después del marcador de fin de archivo (EOI en JPG / IEND en PNG)."""
    total_size = len(raw_bytes)

    if raw_bytes.startswith(JPEG_SOI):
        file_type = "JPEG"
        marker_name = "EOI (0xFF 0xD9)"
        eof_offset, notes = _find_jpeg_eoi_offset(raw_bytes)
    elif raw_bytes.startswith(PNG_SIGNATURE):
        file_type = "PNG"
        marker_name = "IEND (49 45 4E 44)"
        eof_offset, notes = _find_png_iend_offset(raw_bytes)
    else:
        return TrailingDataResult(
            file_type="DESCONOCIDO",
            marker_name="N/A",
            eof_offset=None,
            total_size=total_size,
            trailing_size=0,
            has_trailing_data=False,
            structure_notes=["Formato no reconocido como JPEG o PNG por su firma binaria."],
        )

    if eof_offset is None or eof_offset >= total_size:
        return TrailingDataResult(
            file_type=file_type,
            marker_name=marker_name,
            eof_offset=eof_offset,
            total_size=total_size,
            trailing_size=0,
            has_trailing_data=False,
            structure_notes=notes,
        )

    trailing = raw_bytes[eof_offset:]
    return TrailingDataResult(
        file_type=file_type,
        marker_name=marker_name,
        eof_offset=eof_offset,
        total_size=total_size,
        trailing_size=len(trailing),
        has_trailing_data=len(trailing) > 0,
        trailing_bytes=trailing,
        detected_signatures=_detect_signatures(trailing),
        ascii_preview=_extract_ascii_preview(trailing),
        hexdump_preview=format_hexdump(trailing, max_bytes=512, base_offset=eof_offset),
        structure_notes=notes,
    )
