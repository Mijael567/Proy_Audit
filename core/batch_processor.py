"""Módulo DFIR/DLP: Procesamiento por Lotes (Batch Mode) y empaquetado ZIP consolidado."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.exif_analyzer import analyze_exif
from core.forensics import analyze_trailing_data
from core.reporting import TOOL_VERSION, build_forensic_report_dict, compute_overall_verdict
from core.sanitizer import sanitize_image
from core.steganography import detect_and_extract_lsb
from core.threat_hunting import analyze_threat_hunting


@dataclass
class BatchItemResult:
    """Resultado consolidado de un archivo dentro del lote."""

    filename: str
    sanitized_filename: str | None
    status: str
    error_message: str | None = None
    verdict: str = "Bajo"
    overall_score: int = 0
    has_gps: bool = False
    magic_ok: bool = True
    magic_detail: str = ""
    entropy_global: float = 0.0
    entropy_suspicious: bool = False
    ioc_count: int = 0
    polyglot_count: int = 0
    trailing_bytes: int = 0
    lsb_found: bool = False
    ai_or_edit_traces: str = "Ninguno"
    original_size: int = 0
    sanitized_size: int = 0
    original_md5: str = ""
    original_sha256: str = ""
    sanitized_md5: str = ""
    sanitized_sha256: str = ""
    sanitized_bytes: bytes | None = None
    full_report: dict[str, Any] = field(default_factory=dict)


@dataclass
class BatchProcessResult:
    """Resultado global del procesamiento de un lote de imágenes."""

    processed_at_utc: str
    items: list[BatchItemResult]
    summary_rows: list[dict[str, Any]]
    zip_bytes: bytes
    json_report_str: str
    csv_report_str: str


def _unique_name(candidate: str, used: set[str]) -> str:
    """Garantiza nombres únicos dentro del archivo ZIP si el lote contiene nombres repetidos."""
    if candidate not in used:
        used.add(candidate)
        return candidate
    p = Path(candidate)
    idx = 2
    while True:
        alt = f"{p.stem}_{idx}{p.suffix}"
        if alt not in used:
            used.add(alt)
            return alt
        idx += 1


def process_image_batch(files: list[tuple[str, bytes]]) -> BatchProcessResult:
    """Audita y sanitiza múltiples imágenes y genera un ZIP con imágenes limpias + reportes JSON y CSV."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    items: list[BatchItemResult] = []
    used_sanitized_names: set[str] = set()

    for filename, raw_bytes in files:
        try:
            exif_res = analyze_exif(raw_bytes)
            eof_res = analyze_trailing_data(raw_bytes)
            lsb_res = detect_and_extract_lsb(raw_bytes)
            threat_res = analyze_threat_hunting(
                raw_bytes=raw_bytes,
                filename=filename,
                trailing=eof_res,
                existing_exif_metadata=exif_res.all_metadata,
            )
            san_res = sanitize_image(raw_bytes, filename)
            verdict, overall_score = compute_overall_verdict(exif_res, eof_res, lsb_res, threat_res)

            unique_san_name = _unique_name(san_res.output_filename, used_sanitized_names)
            traces = threat_res.deep_metadata.ai_traces + threat_res.deep_metadata.editing_traces
            traces_str = ", ".join(traces[:3]) if traces else "Ninguno"

            full_rep = build_forensic_report_dict(
                filename=filename,
                exif=exif_res,
                eof=eof_res,
                lsb=lsb_res,
                threat=threat_res,
                ela=None,
                sanitized=san_res,
            )

            items.append(
                BatchItemResult(
                    filename=filename,
                    sanitized_filename=unique_san_name,
                    status="OK",
                    verdict=verdict,
                    overall_score=overall_score,
                    has_gps=exif_res.gps is not None,
                    magic_ok=threat_res.magic.is_match,
                    magic_detail=f"{threat_res.magic.detected_format} ({'OK' if threat_res.magic.is_match else 'SUPLANTADO'})",
                    entropy_global=threat_res.entropy.global_entropy,
                    entropy_suspicious=threat_res.entropy.suspicious_high_entropy,
                    ioc_count=len(threat_res.iocs),
                    polyglot_count=len(threat_res.polyglots),
                    trailing_bytes=eof_res.trailing_size,
                    lsb_found=lsb_res.found,
                    ai_or_edit_traces=traces_str,
                    original_size=exif_res.file_size_bytes,
                    sanitized_size=san_res.after_exif.file_size_bytes,
                    original_md5=exif_res.md5,
                    original_sha256=exif_res.sha256,
                    sanitized_md5=san_res.after_exif.md5,
                    sanitized_sha256=san_res.after_exif.sha256,
                    sanitized_bytes=san_res.clean_bytes,
                    full_report=full_rep,
                )
            )
        except Exception as exc:
            items.append(
                BatchItemResult(
                    filename=filename,
                    sanitized_filename=None,
                    status="ERROR",
                    error_message=str(exc),
                    verdict="Error",
                    original_size=len(raw_bytes),
                )
            )

    summary_rows: list[dict[str, Any]] = []
    for it in items:
        summary_rows.append(
            {
                "Archivo": it.filename,
                "Estado": it.status,
                "Riesgo Global": it.verdict,
                "Puntaje": it.overall_score,
                "Magic Bytes": it.magic_detail if it.status == "OK" else "Error",
                "GPS": "Sí" if it.has_gps else "No",
                "IOCs": it.ioc_count,
                "Políglotas": it.polyglot_count,
                "Post-EOF (B)": it.trailing_bytes,
                "Entropía": round(it.entropy_global, 3),
                "Entropía Sospechosa": "Sí" if it.entropy_suspicious else "No",
                "LSB Oculto": "Sí" if it.lsb_found else "No",
                "Rastros IA/Edición": it.ai_or_edit_traces,
                "Peso Original (B)": it.original_size,
                "Peso Sanitizado (B)": it.sanitized_size,
                "MD5 Original": it.original_md5,
                "SHA-256 Original": it.original_sha256,
                "MD5 Sanitizado": it.sanitized_md5,
                "SHA-256 Sanitizado": it.sanitized_sha256,
            }
        )

    consolidated_json = {
        "herramienta": TOOL_VERSION,
        "modo": "Procesamiento por Lotes (Batch Mode)",
        "fecha_generacion_utc": now_utc,
        "estadisticas_lote": {
            "total_archivos": len(items),
            "procesados_ok": sum(1 for i in items if i.status == "OK"),
            "con_errores": sum(1 for i in items if i.status != "OK"),
            "con_gps": sum(1 for i in items if i.has_gps),
            "con_iocs_o_poliglotas": sum(1 for i in items if (i.ioc_count + i.polyglot_count) > 0),
            "con_magic_suplantado": sum(1 for i in items if i.status == "OK" and not i.magic_ok),
            "con_lsb_oculto": sum(1 for i in items if i.lsb_found),
        },
        "resumen": summary_rows,
        "reportes_detallados": [it.full_report for it in items if it.full_report],
    }
    json_report_str = json.dumps(consolidated_json, ensure_ascii=False, indent=2)

    csv_buf = io.StringIO()
    if summary_rows:
        writer = csv.DictWriter(csv_buf, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)
    csv_report_str = csv_buf.getvalue()

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for it in items:
            if it.sanitized_bytes is not None and it.sanitized_filename:
                zf.writestr(f"imagenes_sanitizadas/{it.sanitized_filename}", it.sanitized_bytes)
        zf.writestr("reporte_consolidado.json", json_report_str.encode("utf-8"))
        # BOM UTF-8 para compatibilidad directa con Microsoft Excel
        zf.writestr("reporte_consolidado.csv", csv_report_str.encode("utf-8-sig"))

    return BatchProcessResult(
        processed_at_utc=now_utc,
        items=items,
        summary_rows=summary_rows,
        zip_bytes=zip_buf.getvalue(),
        json_report_str=json_report_str,
        csv_report_str=csv_report_str,
    )
