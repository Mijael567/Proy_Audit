"""Módulo 1: Extracción de metadatos EXIF, conversión de coordenadas GPS y riesgo de privacidad."""

from __future__ import annotations

import hashlib
import io
import math
from dataclasses import dataclass, field
from typing import Any

from PIL import ExifTags, Image


@dataclass
class GPSData:
    """Coordenadas GPS normalizadas en grados decimales y DMS."""

    latitude: float
    longitude: float
    latitude_dms: str
    longitude_dms: str
    altitude_m: float | None = None


@dataclass
class ExifAnalysisResult:
    """Resultado estructurado del análisis de metadatos y privacidad."""

    image_format: str
    width: int
    height: int
    color_mode: str
    file_size_bytes: int
    sha256: str
    md5: str = ""
    device_make: str | None = None
    device_model: str | None = None
    capture_date: str | None = None
    software: str | None = None
    artist: str | None = None
    gps: GPSData | None = None
    all_metadata: dict[str, str] = field(default_factory=dict)
    exif_tag_count: int = 0
    risk_level: str = "Bajo"
    risk_score: int = 0
    risk_reasons: list[str] = field(default_factory=list)

    @property
    def device_display(self) -> str:
        parts = [p.strip() for p in (self.device_make, self.device_model) if p and p.strip()]
        if not parts:
            return "No disponible"
        if len(parts) == 2 and parts[0].lower() in parts[1].lower():
            return parts[1]
        return " ".join(parts)


def _decode_value(value: Any) -> str:
    """Convierte valores EXIF arbitrarios a una cadena legible segura."""
    if isinstance(value, bytes):
        try:
            decoded = value.decode("utf-8", errors="replace").replace("\x00", "").strip()
            if decoded and all(ch.isprintable() or ch in "\n\r\t" for ch in decoded):
                return decoded[:300]
        except Exception:
            pass
        return f"<datos binarios: {len(value)} bytes>"

    if isinstance(value, (tuple, list)):
        if len(value) > 8:
            return f"<lista de {len(value)} elementos>"
        return ", ".join(_decode_value(v) for v in value)

    text = str(value).replace("\x00", "").strip()
    return text[:300] if text else "—"


def _rational_to_float(value: Any) -> float | None:
    """Convierte un valor racional EXIF (IFDRational, tupla num/den o número) a float."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(float(value)) else None
    if isinstance(value, tuple) and len(value) == 2:
        num, den = value
        if den == 0:
            return None
        result = float(num) / float(den)
        return result if math.isfinite(result) else None
    try:
        result = float(value)
        return result if math.isfinite(result) else None
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _dms_to_decimal(dms: Any, ref: Any) -> tuple[float | None, str]:
    """Convierte coordenadas DMS (grados, minutos, segundos) y referencia N/S/E/W a decimal."""
    if not isinstance(dms, (tuple, list)) or len(dms) != 3:
        return None, ""

    deg = _rational_to_float(dms[0])
    minutes = _rational_to_float(dms[1])
    seconds = _rational_to_float(dms[2])
    if deg is None or minutes is None or seconds is None:
        return None, ""

    ref_str = ""
    if isinstance(ref, bytes):
        ref_str = ref.decode("ascii", errors="ignore").strip().upper()
    elif ref is not None:
        ref_str = str(ref).strip().upper()

    decimal = abs(deg) + (abs(minutes) / 60.0) + (abs(seconds) / 3600.0)
    if ref_str in ("S", "W"):
        decimal = -decimal

    dms_str = f"{int(abs(deg))}° {int(abs(minutes))}' {abs(seconds):.2f}\" {ref_str}".strip()
    return round(decimal, 6), dms_str


def _extract_gps(gps_ifd: dict[Any, Any]) -> GPSData | None:
    """Extrae y normaliza la información GPS del sub-IFD GPSInfo."""
    if not gps_ifd:
        return None

    named: dict[str, Any] = {}
    for tag_id, val in gps_ifd.items():
        tag_name = ExifTags.GPSTAGS.get(tag_id, str(tag_id))
        named[tag_name] = val

    lat_val = named.get("GPSLatitude")
    lat_ref = named.get("GPSLatitudeRef")
    lon_val = named.get("GPSLongitude")
    lon_ref = named.get("GPSLongitudeRef")

    lat_dec, lat_dms = _dms_to_decimal(lat_val, lat_ref)
    lon_dec, lon_dms = _dms_to_decimal(lon_val, lon_ref)

    if lat_dec is None or lon_dec is None:
        return None
    if not (-90.0 <= lat_dec <= 90.0 and -180.0 <= lon_dec <= 180.0):
        return None

    altitude = _rational_to_float(named.get("GPSAltitude"))
    if altitude is not None:
        alt_ref = named.get("GPSAltitudeRef", 0)
        if isinstance(alt_ref, bytes):
            alt_ref = alt_ref[0] if alt_ref else 0
        if alt_ref == 1:
            altitude = -abs(altitude)
        altitude = round(altitude, 2)

    return GPSData(
        latitude=lat_dec,
        longitude=lon_dec,
        latitude_dms=lat_dms,
        longitude_dms=lon_dms,
        altitude_m=altitude,
    )


def _calculate_privacy_risk(result: ExifAnalysisResult) -> tuple[str, int, list[str]]:
    """Calcula el nivel de riesgo de privacidad (Bajo, Medio, Alto) y justifica los hallazgos."""
    score = 0
    reasons: list[str] = []

    if result.gps is not None:
        score += 65
        reasons.append(
            f"Coordenadas GPS exactas expuestas ({result.gps.latitude:.6f}, {result.gps.longitude:.6f})."
        )

    if result.device_make or result.device_model:
        score += 20
        reasons.append(f"Identificación del dispositivo expuesta ({result.device_display}).")

    if result.capture_date:
        score += 10
        reasons.append(f"Fecha y hora exacta de captura registrada ({result.capture_date}).")

    if result.software:
        score += 10
        reasons.append(f"Software o firmware detectado ({result.software}).")

    sensitive_owner_keys = ("Artist", "Copyright", "BodySerialNumber", "CameraOwnerName", "HostComputer")
    exposed_owner = [k for k in sensitive_owner_keys if k in result.all_metadata]
    if exposed_owner:
        score += 15
        reasons.append(f"Datos de autoría o número de serie presentes ({', '.join(exposed_owner)}).")

    if result.exif_tag_count >= 10:
        score += 10
        reasons.append(f"Alta densidad de metadatos incrustados ({result.exif_tag_count} etiquetas).")

    score = min(score, 100)

    if result.gps is not None or score >= 60:
        level = "Alto"
    elif score >= 20:
        level = "Medio"
    else:
        level = "Bajo"
        if not reasons:
            reasons.append("No se detectaron metadatos personales, de dispositivo ni geolocalización.")

    return level, score, reasons


def analyze_exif(raw_bytes: bytes) -> ExifAnalysisResult:
    """Analiza metadatos EXIF, propiedades de imagen, GPS y riesgo de privacidad."""
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    md5 = hashlib.md5(raw_bytes).hexdigest()

    with Image.open(io.BytesIO(raw_bytes)) as img:
        img_format = (img.format or "DESCONOCIDO").upper()
        width, height = img.size
        color_mode = img.mode

        metadata: dict[str, str] = {}
        gps_data: GPSData | None = None

        exif = img.getexif()
        if exif:
            for tag_id, value in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                if tag_name in ("GPSInfo", "ExifOffset", "InteroperabilityOffset"):
                    continue
                metadata[tag_name] = _decode_value(value)

            # Sub-IFD Exif (DateTimeOriginal, LensModel, BodySerialNumber, etc.)
            try:
                exif_ifd = exif.get_ifd(ExifTags.IFD.Exif)
                for tag_id, value in exif_ifd.items():
                    tag_name = ExifTags.TAGS.get(tag_id, f"ExifTag_{tag_id}")
                    if tag_name == "MakerNote":
                        metadata[tag_name] = f"<MakerNote binario: {len(value) if hasattr(value, '__len__') else '?'} bytes>"
                    else:
                        metadata[tag_name] = _decode_value(value)
            except Exception:
                pass

            # Sub-IFD GPSInfo
            try:
                gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
                if gps_ifd:
                    gps_data = _extract_gps(gps_ifd)
                    for tag_id, value in gps_ifd.items():
                        tag_name = ExifTags.GPSTAGS.get(tag_id, f"GPSTag_{tag_id}")
                        metadata[tag_name] = _decode_value(value)
            except Exception:
                pass

        # Metadatos textuales adicionales en PNG (tEXt, iTXt, zTXt) o info de Pillow
        ignored_info_keys = {"exif", "icc_profile", "jfif", "jfif_version", "jfif_unit", "jfif_density", "dpi", "transparency", "gamma", "chromaticity", "srgb", "progressive", "adobe", "adobe_transform"}
        for key, val in img.info.items():
            if key.lower() in ignored_info_keys:
                continue
            label = f"Info:{key}"
            if label not in metadata and key not in metadata:
                metadata[label] = _decode_value(val)

    device_make = metadata.get("Make")
    device_model = metadata.get("Model")
    capture_date = (
        metadata.get("DateTimeOriginal")
        or metadata.get("DateTimeDigitized")
        or metadata.get("DateTime")
    )
    software = metadata.get("Software")
    artist = metadata.get("Artist") or metadata.get("Copyright")

    result = ExifAnalysisResult(
        image_format=img_format,
        width=width,
        height=height,
        color_mode=color_mode,
        file_size_bytes=len(raw_bytes),
        sha256=sha256,
        md5=md5,
        device_make=device_make,
        device_model=device_model,
        capture_date=capture_date,
        software=software,
        artist=artist,
        gps=gps_data,
        all_metadata=metadata,
        exif_tag_count=len(metadata),
    )

    level, score, reasons = _calculate_privacy_risk(result)
    result.risk_level = level
    result.risk_score = score
    result.risk_reasons = reasons
    return result
