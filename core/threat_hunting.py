"""Módulo DFIR: Threat Hunting, Análisis Binario, Entropía de Shannon, IOCs/Políglotas y Metadatos Profundos."""

from __future__ import annotations

import math
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from core.forensics import PNG_SIGNATURE, TrailingDataResult, analyze_trailing_data


# Firmas mágicas de cabecera (Magic Bytes)
HEADER_SIGNATURES: list[tuple[bytes, str, set[str]]] = [
    (b"\xFF\xD8\xFF", "JPEG", {".jpg", ".jpeg", ".jpe", ".jfif"}),
    (b"\x89PNG\r\n\x1a\n", "PNG", {".png"}),
    (b"GIF87a", "GIF", {".gif"}),
    (b"GIF89a", "GIF", {".gif"}),
    (b"RIFF", "WEBP/RIFF", {".webp"}),
    (b"BM", "BMP", {".bmp"}),
    (b"II*\x00", "TIFF", {".tif", ".tiff"}),
    (b"MM\x00*", "TIFF", {".tif", ".tiff"}),
    (b"%PDF-", "PDF", {".pdf"}),
    (b"PK\x03\x04", "ZIP/DOCX/APK", {".zip", ".docx", ".xlsx", ".pptx", ".apk", ".jar"}),
    (b"Rar!\x1a\x07", "RAR", {".rar"}),
    (b"7z\xBC\xAF\x27\x1C", "7-Zip", {".7z"}),
    (b"\x1f\x8b\x08", "GZIP", {".gz"}),
    (b"MZ", "PE/EXE (Windows)", {".exe", ".dll", ".sys"}),
    (b"\x7fELF", "ELF (Linux)", {".elf", ".so", ".bin"}),
]

# Firmas de archivos incrustados (políglotas) buscadas a partir de offset > 0
EMBEDDED_POLYGLOT_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"PK\x03\x04", "Archivo ZIP / DOCX / APK incrustado (PK\\x03\\x04)", "Alta"),
    (b"%PDF-", "Documento PDF incrustado (%PDF-)", "Alta"),
    (b"Rar!\x1a\x07", "Archivo comprimido RAR incrustado", "Alta"),
    (b"7z\xBC\xAF\x27\x1C", "Archivo comprimido 7-Zip incrustado", "Alta"),
    (b"\x7fELF", "Ejecutable binario ELF incrustado", "Crítica"),
    (b"\x89PNG\r\n\x1a\n", "Imagen PNG concatenada (políglota)", "Media"),
    (b"SQLite format 3\x00", "Base de datos SQLite incrustada", "Alta"),
]

# Espacios de nombres XML/XMP benignos que no deben reportarse como URLs maliciosas
BENIGN_URL_PREFIXES = (
    "http://ns.adobe.com/",
    "https://ns.adobe.com/",
    "http://www.w3.org/",
    "https://www.w3.org/",
    "http://purl.org/",
    "http://iptc.org/",
    "http://ns.useplus.org/",
    "http://cipa.jp/",
    "http://ns.microsoft.com/",
    "http://www.iec.ch/",
    "http://ns.apple.com/",
    "http://ns.google.com/",
    "http://schemas.openxmlformats.org/",
)

# Patrones de cadenas sospechosas (webshells, scripts, comandos)
SUSPICIOUS_PATTERNS: list[tuple[re.Pattern[bytes], str, str]] = [
    (re.compile(rb"<\?php", re.IGNORECASE), "Código PHP embebido (<?php)", "Crítica"),
    (re.compile(rb"<script[\s>]", re.IGNORECASE), "Etiqueta HTML <script>", "Crítica"),
    (re.compile(rb"powershell(?:\.exe)?\b", re.IGNORECASE), "Comando PowerShell", "Crítica"),
    (re.compile(rb"invoke-expression|(?:\b|\s)iex\s*\(", re.IGNORECASE), "Ejecución dinámica PowerShell (IEX)", "Crítica"),
    (re.compile(rb"\bcmd\.exe\b|/bin/(?:ba)?sh\b", re.IGNORECASE), "Referencia a intérprete de comandos", "Alta"),
    (re.compile(rb"\b(?:eval|system|shell_exec|passthru|base64_decode)\s*\(", re.IGNORECASE), "Función de ejecución/decodificación dinámica", "Alta"),
    (re.compile(rb"javascript:", re.IGNORECASE), "Esquema javascript: embebido", "Alta"),
    (re.compile(rb"\b(?:wget|curl)\s+https?://", re.IGNORECASE), "Comando de descarga remota (wget/curl)", "Alta"),
]

URL_REGEX = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{5,180}")
IPV4_REGEX = re.compile(
    rb"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}"
    rb"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9.])"
)

# Rastros de generación por IA y software de edición
AI_SIGNATURE_KEYWORDS: list[tuple[str, str]] = [
    ("stable diffusion", "Stable Diffusion"),
    ("automatic1111", "Stable Diffusion (AUTOMATIC1111)"),
    ("comfyui", "ComfyUI"),
    ("midjourney", "Midjourney"),
    ("dall-e", "DALL-E / OpenAI"),
    ("dall·e", "DALL-E / OpenAI"),
    ("openai", "OpenAI"),
    ("firefly", "Adobe Firefly (IA)"),
    ("trainedalgorithmicmedia", "IPTC DigitalSourceType: Generado por IA"),
    ("compositewithtrainedalgorithmicmedia", "IPTC DigitalSourceType: Compuesto con IA"),
    ("c2pa", "Manifiesto de procedencia C2PA / Content Credentials"),
    ("jumb", "Contenedor JUMBF / C2PA"),
    ("cfg scale:", "Parámetros de difusión (Stable Diffusion)"),
    ("negative prompt:", "Prompt negativo de generación por IA"),
    ("imagen", "Google Imagen / Gemini"),
    ("gemini", "Google Gemini"),
]

EDITING_SOFTWARE_KEYWORDS: list[tuple[str, str]] = [
    ("photoshop", "Adobe Photoshop"),
    ("lightroom", "Adobe Lightroom"),
    ("illustrator", "Adobe Illustrator"),
    ("gimp", "GIMP"),
    ("canva", "Canva"),
    ("affinity", "Affinity Photo"),
    ("snapseed", "Snapseed"),
    ("picsart", "PicsArt"),
    ("paint.net", "Paint.NET"),
    ("imagemagick", "ImageMagick"),
    ("pillow", "Python Pillow"),
    ("exiftool", "ExifTool"),
]


@dataclass
class MagicBytesResult:
    """Resultado de verificación entre Magic Bytes reales y extensión declarada."""

    filename: str
    declared_extension: str
    detected_format: str
    header_hex: str
    is_match: bool
    is_spoofed: bool
    message: str


@dataclass
class EntropyResult:
    """Resultado del cálculo de entropía de Shannon global y por zonas."""

    global_entropy: float
    header_entropy: float
    body_entropy: float
    trailing_entropy: float | None
    max_block_entropy: float
    block_entropies: list[float] = field(default_factory=list)
    suspicious_high_entropy: bool = False
    status_label: str = "Normal"
    explanation: str = ""


@dataclass
class IOCFinding:
    """Hallazgo individual de IOC o archivo políglota incrustado."""

    category: str
    indicator: str
    offset: int
    zone: str
    severity: str


@dataclass
class DeepMetadataResult:
    """Metadatos profundos extraídos de chunks PNG (tEXt/iTXt/zTXt) y paquetes XMP."""

    png_text_chunks: dict[str, str] = field(default_factory=dict)
    xmp_fields: dict[str, str] = field(default_factory=dict)
    has_xmp: bool = False
    ai_traces: list[str] = field(default_factory=list)
    editing_traces: list[str] = field(default_factory=list)


@dataclass
class ThreatHuntingResult:
    """Consolidado del módulo de Threat Hunting y Análisis Binario."""

    magic: MagicBytesResult
    entropy: EntropyResult
    iocs: list[IOCFinding] = field(default_factory=list)
    polyglots: list[IOCFinding] = field(default_factory=list)
    deep_metadata: DeepMetadataResult = field(default_factory=DeepMetadataResult)
    threat_level: str = "Bajo"
    threat_score: int = 0
    threat_reasons: list[str] = field(default_factory=list)


def calculate_shannon_entropy(data: bytes) -> float:
    """Calcula la entropía de Shannon en bits por byte (0.0 a 8.0) usando numpy."""
    if not data:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    probs = counts[counts > 0] / arr.size
    entropy = float(-np.sum(probs * np.log2(probs)))
    return round(min(max(entropy, 0.0), 8.0), 4)


def check_magic_bytes(raw_bytes: bytes, filename: str) -> MagicBytesResult:
    """Compara la firma hexadecimal real del archivo con su extensión declarada."""
    ext = Path(filename).suffix.lower() or "(sin extensión)"
    header_hex = " ".join(f"{b:02X}" for b in raw_bytes[:16])

    detected_fmt = "DESCONOCIDO"
    valid_exts: set[str] = set()

    for magic, fmt_name, allowed_exts in HEADER_SIGNATURES:
        if raw_bytes.startswith(magic):
            if magic == b"RIFF" and raw_bytes[8:12] == b"WEBP":
                detected_fmt = "WEBP"
                valid_exts = {".webp"}
            else:
                detected_fmt = fmt_name
                valid_exts = allowed_exts
            break

    is_match = ext in valid_exts if valid_exts else False
    is_spoofed = not is_match

    if is_match:
        message = f"Firma hexadecimal ({detected_fmt}) coherente con la extensión `{ext}`."
    elif detected_fmt == "DESCONOCIDO":
        message = f"Firma hexadecimal no reconocida para la extensión `{ext}`. Posible archivo corrupto o formato ofuscado."
    else:
        message = (
            f"¡ALERTA DE SUPLANTACIÓN! La extensión declarada es `{ext}`, pero los Magic Bytes reales corresponden a **{detected_fmt}**."
        )

    return MagicBytesResult(
        filename=filename,
        declared_extension=ext,
        detected_format=detected_fmt,
        header_hex=header_hex,
        is_match=is_match,
        is_spoofed=is_spoofed,
        message=message,
    )


def analyze_entropy(raw_bytes: bytes, trailing: TrailingDataResult) -> EntropyResult:
    """Analiza entropía global, por zonas (cabecera, cuerpo, post-EOF) y por bloques."""
    global_ent = calculate_shannon_entropy(raw_bytes)

    header_slice = raw_bytes[: min(2048, len(raw_bytes))]
    header_ent = calculate_shannon_entropy(header_slice)

    eof_off = trailing.eof_offset if trailing.eof_offset is not None else len(raw_bytes)
    body_slice = raw_bytes[min(2048, eof_off) : eof_off] if eof_off > 2048 else raw_bytes[:eof_off]
    body_ent = calculate_shannon_entropy(body_slice) if body_slice else global_ent

    trailing_ent: float | None = None
    if trailing.has_trailing_data and trailing.trailing_bytes:
        trailing_ent = calculate_shannon_entropy(trailing.trailing_bytes)

    # Perfil de entropía por bloques (hasta 64 bloques representativos)
    n = len(raw_bytes)
    block_size = max(1024, math.ceil(n / 64)) if n > 0 else 1024
    blocks: list[float] = []
    for start in range(0, n, block_size):
        chunk = raw_bytes[start : start + block_size]
        if len(chunk) >= 64:
            blocks.append(calculate_shannon_entropy(chunk))
    if not blocks:
        blocks = [global_ent]
    max_block_ent = max(blocks)

    # Evaluación forense de umbral > 7.5 en zonas inesperadas
    suspicious = False
    reasons: list[str] = []

    if trailing_ent is not None and trailing_ent > 7.5:
        suspicious = True
        reasons.append(
            f"Entropía muy elevada ({trailing_ent:.2f} > 7.5) en datos anexados post-EOF: fuerte indicio de payload cifrado o comprimido."
        )
    if header_ent > 7.5:
        suspicious = True
        reasons.append(
            f"Entropía inusualmente alta en la zona de cabecera ({header_ent:.2f} > 7.5), donde suelen predominar metadatos estructurados."
        )

    if suspicious:
        status_label = "Sospechosa (>7.5 en zona anómala)"
        explanation = " ".join(reasons)
    elif global_ent > 7.5:
        status_label = "Alta (Compresión / Media)"
        explanation = (
            f"Entropía global de {global_ent:.2f}/8.0 (>7.5). Es habitual en imágenes JPEG/PNG altamente comprimidas, "
            "pero conviene correlacionarla con el análisis post-EOF, LSB y ELA."
        )
    elif global_ent >= 6.5:
        status_label = "Moderada"
        explanation = f"Entropía global de {global_ent:.2f}/8.0, acorde con contenido gráfico comprimido estándar."
    else:
        status_label = "Baja / Normal"
        explanation = f"Entropía global de {global_ent:.2f}/8.0, típica de gráficos con amplias zonas uniformes o texto sin cifrar."

    return EntropyResult(
        global_entropy=global_ent,
        header_entropy=header_ent,
        body_entropy=body_ent,
        trailing_entropy=trailing_ent,
        max_block_entropy=max_block_ent,
        block_entropies=blocks,
        suspicious_high_entropy=suspicious,
        status_label=status_label,
        explanation=explanation,
    )


def _offset_zone(offset: int, eof_offset: int | None) -> str:
    """Clasifica el offset en Cabecera/Metadatos, Cuerpo o Post-EOF."""
    if eof_offset is not None and offset >= eof_offset:
        return "Post-EOF (anexado)"
    if offset < 4096:
        return "Cabecera / Metadatos"
    return "Cuerpo de archivo"


def _has_verified_pe_executable(raw_bytes: bytes) -> int | None:
    """Busca ejecutables PE/Windows incrustados (offset > 0) verificando firma PE real para evitar falsos positivos."""
    pos = 1
    n = len(raw_bytes)
    while pos < n - 64:
        idx = raw_bytes.find(b"MZ", pos)
        if idx == -1 or idx + 64 > n:
            break
        # Verificar stub DOS o puntero e_lfanew -> 'PE\x00\x00'
        e_lfanew = struct.unpack_from("<I", raw_bytes, idx + 60)[0]
        if 64 <= e_lfanew <= 1024 and idx + e_lfanew + 4 <= n:
            if raw_bytes[idx + e_lfanew : idx + e_lfanew + 4] == b"PE\x00\x00":
                return idx
        if b"This program cannot be run" in raw_bytes[idx : idx + 256]:
            return idx
        pos = idx + 2
    return None


def scan_iocs_and_polyglots(
    raw_bytes: bytes, trailing: TrailingDataResult
) -> tuple[list[IOCFinding], list[IOCFinding]]:
    """Escanea firmas de archivos políglotas incrustados y cadenas IOC sospechosas."""
    polyglots: list[IOCFinding] = []
    iocs: list[IOCFinding] = []
    eof_off = trailing.eof_offset

    # 1) Firmas de archivos incrustados (buscados desde offset >= 1)
    for magic, label, severity in EMBEDDED_POLYGLOT_SIGNATURES:
        idx = raw_bytes.find(magic, 1)
        if idx != -1:
            polyglots.append(
                IOCFinding(
                    category="Políglota / Archivo Incrustado",
                    indicator=label,
                    offset=idx,
                    zone=_offset_zone(idx, eof_off),
                    severity=severity,
                )
            )

    # JPEG concatenado únicamente en zona post-EOF (o dentro de PNG)
    if trailing.file_type == "PNG":
        jpg_idx = raw_bytes.find(b"\xFF\xD8\xFF", 8)
        if jpg_idx != -1:
            polyglots.append(
                IOCFinding(
                    category="Políglota / Archivo Incrustado",
                    indicator="Imagen JPEG incrustada dentro de PNG",
                    offset=jpg_idx,
                    zone=_offset_zone(jpg_idx, eof_off),
                    severity="Media",
                )
            )
    elif trailing.has_trailing_data and eof_off is not None:
        jpg_tail_idx = trailing.trailing_bytes.find(b"\xFF\xD8\xFF")
        if jpg_tail_idx != -1:
            polyglots.append(
                IOCFinding(
                    category="Políglota / Archivo Incrustado",
                    indicator="Imagen JPEG concatenada tras EOI (políglota)",
                    offset=eof_off + jpg_tail_idx,
                    zone="Post-EOF (anexado)",
                    severity="Alta",
                )
            )

    # Ejecutable PE/Windows verificado
    pe_idx = _has_verified_pe_executable(raw_bytes)
    if pe_idx is not None:
        polyglots.append(
            IOCFinding(
                category="Políglota / Ejecutable",
                indicator="Ejecutable Windows PE/MZ verificado incrustado",
                offset=pe_idx,
                zone=_offset_zone(pe_idx, eof_off),
                severity="Crítica",
            )
        )

    # 2) Cadenas sospechosas (webshells, scripts, comandos)
    seen_indicators: set[tuple[str, str]] = set()
    for pattern, label, severity in SUSPICIOUS_PATTERNS:
        for match in pattern.finditer(raw_bytes):
            snippet_start = max(0, match.start() - 10)
            snippet_end = min(len(raw_bytes), match.end() + 40)
            snippet = raw_bytes[snippet_start:snippet_end].decode("utf-8", errors="replace")
            snippet = "".join(ch if ch.isprintable() else " " for ch in snippet).strip()
            key = (label, snippet[:60])
            if key in seen_indicators:
                continue
            seen_indicators.add(key)
            iocs.append(
                IOCFinding(
                    category="Patrón Malicioso / Script",
                    indicator=f"{label}: {snippet[:80]}",
                    offset=match.start(),
                    zone=_offset_zone(match.start(), eof_off),
                    severity=severity,
                )
            )
            if len(iocs) >= 40:
                break

    # 3) URLs (filtrando namespaces XML/XMP estándar)
    for match in URL_REGEX.finditer(raw_bytes):
        url = match.group(0).decode("ascii", errors="ignore").rstrip(".,;)\"'<>")
        if any(url.lower().startswith(prefix) for prefix in BENIGN_URL_PREFIXES):
            continue
        key = ("URL", url)
        if key in seen_indicators:
            continue
        seen_indicators.add(key)
        zone = _offset_zone(match.start(), eof_off)
        iocs.append(
            IOCFinding(
                category="URL Detectada",
                indicator=url,
                offset=match.start(),
                zone=zone,
                severity="Alta" if zone.startswith("Post-EOF") else "Media",
            )
        )
        if len(iocs) >= 50:
            break

    # 4) Direcciones IPv4 (excluyendo 0.0.0.0 y prefijos de versión comunes como 1.0.0.0 / 2.3.0.0)
    benign_ips = {"0.0.0.0", "1.0.0.0", "2.0.0.0", "2.3.0.0", "2.2.0.0"}
    for match in IPV4_REGEX.finditer(raw_bytes):
        ip_str = match.group(0).decode("ascii", errors="ignore")
        if ip_str in benign_ips:
            continue
        # Evitar coincidencia accidental en ruido binario dentro del cuerpo comprimido:
        # exigir contexto imprimible alrededor o presencia en cabecera/post-EOF
        zone = _offset_zone(match.start(), eof_off)
        ctx = raw_bytes[max(0, match.start() - 4) : min(len(raw_bytes), match.end() + 4)]
        printable_ctx = sum(1 for b in ctx if 32 <= b <= 126 or b in (9, 10, 13)) / max(len(ctx), 1)
        if zone == "Cuerpo de archivo" and printable_ctx < 0.85:
            continue
        key = ("IPv4", ip_str)
        if key in seen_indicators:
            continue
        seen_indicators.add(key)
        iocs.append(
            IOCFinding(
                category="Dirección IPv4",
                indicator=ip_str,
                offset=match.start(),
                zone=zone,
                severity="Alta" if zone.startswith("Post-EOF") else "Media",
            )
        )

    return iocs, polyglots


def _parse_png_text_chunks(raw_bytes: bytes) -> dict[str, str]:
    """Extrae chunks textuales PNG: tEXt, zTXt e iTXt directamente desde los bytes crudos."""
    results: dict[str, str] = {}
    if not raw_bytes.startswith(PNG_SIGNATURE):
        return results

    pos = 8
    n = len(raw_bytes)
    while pos + 8 <= n:
        length = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
        ctype = raw_bytes[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > n:
            break
        chunk_data = raw_bytes[data_start:data_end]
        pos = data_end + 4

        try:
            if ctype == b"tEXt":
                sep = chunk_data.find(b"\x00")
                if sep != -1:
                    key = chunk_data[:sep].decode("latin-1", errors="replace").strip()
                    val = chunk_data[sep + 1 :].decode("latin-1", errors="replace").strip()
                    if key:
                        results[f"tEXt:{key}"] = val[:600]
            elif ctype == b"zTXt":
                sep = chunk_data.find(b"\x00")
                if sep != -1 and sep + 2 <= len(chunk_data):
                    key = chunk_data[:sep].decode("latin-1", errors="replace").strip()
                    comp_method = chunk_data[sep + 1]
                    if comp_method == 0:
                        val = zlib.decompress(chunk_data[sep + 2 :]).decode("latin-1", errors="replace").strip()
                        if key:
                            results[f"zTXt:{key}"] = val[:600]
            elif ctype == b"iTXt":
                sep1 = chunk_data.find(b"\x00")
                if sep1 != -1 and sep1 + 3 <= len(chunk_data):
                    key = chunk_data[:sep1].decode("utf-8", errors="replace").strip()
                    comp_flag = chunk_data[sep1 + 1]
                    rest = chunk_data[sep1 + 3 :]
                    sep2 = rest.find(b"\x00")
                    if sep2 != -1:
                        rest = rest[sep2 + 1 :]
                        sep3 = rest.find(b"\x00")
                        if sep3 != -1:
                            text_bytes = rest[sep3 + 1 :]
                            if comp_flag == 1:
                                text_bytes = zlib.decompress(text_bytes)
                            val = text_bytes.decode("utf-8", errors="replace").strip()
                            if key:
                                results[f"iTXt:{key}"] = val[:600]
        except Exception:
            continue

        if ctype == b"IEND":
            break

    return results


def _extract_xmp_fields(raw_bytes: bytes) -> tuple[bool, dict[str, str]]:
    """Extrae metadatos XMP incrustados en paquetes <x:xmpmeta> o <rdf:RDF>."""
    start = raw_bytes.find(b"<x:xmpmeta")
    end_tag = b"</x:xmpmeta>"
    if start == -1:
        start = raw_bytes.find(b"<rdf:RDF")
        end_tag = b"</rdf:RDF>"
    if start == -1:
        return False, {}

    end = raw_bytes.find(end_tag, start)
    if end == -1:
        return False, {}

    xml_bytes = raw_bytes[start : end + len(end_tag)]
    fields: dict[str, str] = {}

    try:
        root = ET.fromstring(xml_bytes)
        for elem in root.iter():
            tag_local = elem.tag.split("}", 1)[-1]
            # Atributos XMP (frecuentes en rdf:Description)
            for attr_name, attr_val in elem.attrib.items():
                attr_local = attr_name.split("}", 1)[-1]
                if attr_local in ("about", "xmptk"):
                    continue
                val_clean = attr_val.strip()
                if val_clean and not val_clean.startswith("http://ns."):
                    fields[f"XMP:{attr_local}"] = val_clean[:400]
            # Texto interno de nodos hoja
            if elem.text and elem.text.strip():
                val_clean = elem.text.strip()
                if tag_local not in ("li", "Seq", "Bag", "Alt", "RDF", "xmpmeta"):
                    fields[f"XMP:{tag_local}"] = val_clean[:400]
                elif tag_local == "li":
                    idx_key = f"XMP:Item_{len(fields) + 1}"
                    fields[idx_key] = val_clean[:400]
    except Exception:
        # Fallback regex para XML parcialmente malformado
        decoded = xml_bytes.decode("utf-8", errors="replace")
        for m in re.finditer(r"([a-zA-Z0-9_]+:[a-zA-Z0-9_]+)=\"([^\"]{1,250})\"", decoded):
            k, v = m.group(1), m.group(2)
            if not k.startswith("xmlns"):
                fields[f"XMP:{k}"] = v

    return True, fields


def extract_deep_metadata(
    raw_bytes: bytes, existing_exif_metadata: dict[str, str] | None = None
) -> DeepMetadataResult:
    """Extrae chunks PNG tEXt/iTXt/zTXt, XMP y detecta rastros de edición o generación por IA."""
    png_chunks = _parse_png_text_chunks(raw_bytes)
    has_xmp, xmp_fields = _extract_xmp_fields(raw_bytes)

    corpus_parts: list[str] = []
    for k, v in png_chunks.items():
        corpus_parts.append(f"{k} {v}")
    for k, v in xmp_fields.items():
        corpus_parts.append(f"{k} {v}")
    if existing_exif_metadata:
        for k, v in existing_exif_metadata.items():
            corpus_parts.append(f"{k} {v}")

    # También revisar marcadores C2PA / JUMBF en cabecera/metadatos
    if b"c2pa" in raw_bytes[:65536].lower() or b"jumb" in raw_bytes[:65536]:
        corpus_parts.append("c2pa jumb")

    corpus = "\n".join(corpus_parts).lower()

    ai_traces: list[str] = []
    for keyword, label in AI_SIGNATURE_KEYWORDS:
        if keyword in corpus and label not in ai_traces:
            ai_traces.append(label)

    editing_traces: list[str] = []
    for keyword, label in EDITING_SOFTWARE_KEYWORDS:
        if keyword in corpus and label not in editing_traces:
            editing_traces.append(label)

    return DeepMetadataResult(
        png_text_chunks=png_chunks,
        xmp_fields=xmp_fields,
        has_xmp=has_xmp,
        ai_traces=ai_traces,
        editing_traces=editing_traces,
    )


def analyze_threat_hunting(
    raw_bytes: bytes,
    filename: str,
    trailing: TrailingDataResult | None = None,
    existing_exif_metadata: dict[str, str] | None = None,
) -> ThreatHuntingResult:
    """Ejecuta el pipeline completo de Threat Hunting y análisis binario."""
    eof_res = trailing if trailing is not None else analyze_trailing_data(raw_bytes)
    magic = check_magic_bytes(raw_bytes, filename)
    entropy = analyze_entropy(raw_bytes, eof_res)
    iocs, polyglots = scan_iocs_and_polyglots(raw_bytes, eof_res)
    deep_meta = extract_deep_metadata(raw_bytes, existing_exif_metadata)

    score = 0
    reasons: list[str] = []

    if magic.is_spoofed:
        score += 45
        reasons.append(f"Extensión suplantada: `{magic.declared_extension}` vs Magic Bytes `{magic.detected_format}`.")

    if polyglots:
        score += 40
        reasons.append(f"{len(polyglots)} firma(s) de archivo políglota/incrustado detectadas.")

    critical_iocs = [i for i in iocs if i.severity == "Crítica"]
    if critical_iocs:
        score += 45
        reasons.append(f"{len(critical_iocs)} indicador(es) críticos de script/comando sospechoso detectados.")
    elif iocs:
        score += 20
        reasons.append(f"{len(iocs)} indicador(es) IOC (URLs/IPs) detectados en los bytes del archivo.")

    if entropy.suspicious_high_entropy:
        score += 25
        reasons.append("Entropía de Shannon > 7.5 detectada en zona anómala (post-EOF o cabecera).")

    if eof_res.has_trailing_data and not polyglots:
        score += 20
        reasons.append(f"{eof_res.trailing_size:,} bytes ocultos anexados tras {eof_res.marker_name}.")

    if deep_meta.ai_traces:
        score += 10
        reasons.append(f"Rastros de generación/procedencia IA detectados ({', '.join(deep_meta.ai_traces[:2])}).")

    score = min(score, 100)

    if score >= 75 or critical_iocs:
        level = "Crítico"
    elif score >= 45:
        level = "Alto"
    elif score >= 15:
        level = "Medio"
    else:
        level = "Bajo"
        if not reasons:
            reasons.append("Sin anomalías binarias, suplantación de extensión ni IOCs detectados.")

    return ThreatHuntingResult(
        magic=magic,
        entropy=entropy,
        iocs=iocs,
        polyglots=polyglots,
        deep_metadata=deep_meta,
        threat_level=level,
        threat_score=score,
        threat_reasons=reasons,
    )
