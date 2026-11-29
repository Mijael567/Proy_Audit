"""Módulo DFIR: Cadena de Custodia y Generación de Reportes Forenses (JSON y HTML imprimible a PDF)."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any

from core.exif_analyzer import ExifAnalysisResult
from core.forensics import TrailingDataResult
from core.sanitizer import SanitizationResult
from core.steganography import LSBExtractResult
from core.steganalysis import ELAResult
from core.threat_hunting import ThreatHuntingResult


TOOL_VERSION = "ImgX-Ray DFIR & DLP Suite v2.0"


def compute_overall_verdict(
    exif: ExifAnalysisResult,
    eof: TrailingDataResult,
    lsb: LSBExtractResult,
    threat: ThreatHuntingResult,
) -> tuple[str, int]:
    """Combina el riesgo de privacidad (DLP) y el riesgo de amenazas (DFIR) en un veredicto global."""
    score = max(exif.risk_score, threat.threat_score)
    if lsb.found:
        score = max(score, 70)
    if eof.has_trailing_data:
        score = max(score, 65)

    if threat.threat_level == "Crítico" or score >= 80:
        return "Crítico", min(score, 100)
    if exif.risk_level == "Alto" or threat.threat_level == "Alto" or score >= 55:
        return "Alto", min(score, 100)
    if exif.risk_level == "Medio" or threat.threat_level == "Medio" or score >= 20:
        return "Medio", min(score, 100)
    return "Bajo", min(score, 100)


def build_forensic_report_dict(
    filename: str,
    exif: ExifAnalysisResult,
    eof: TrailingDataResult,
    lsb: LSBExtractResult,
    threat: ThreatHuntingResult,
    ela: ELAResult | None = None,
    sanitized: SanitizationResult | None = None,
) -> dict[str, Any]:
    """Construye el diccionario estructurado completo del reporte DFIR/DLP."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    overall_level, overall_score = compute_overall_verdict(exif, eof, lsb, threat)

    custody: dict[str, Any] = {
        "original": {
            "archivo": filename,
            "tamano_bytes": exif.file_size_bytes,
            "md5": exif.md5,
            "sha256": exif.sha256,
        },
        "sanitizada": None,
    }
    if sanitized is not None:
        custody["sanitizada"] = {
            "archivo": sanitized.output_filename,
            "tamano_bytes": sanitized.after_exif.file_size_bytes,
            "reduccion_bytes": sanitized.size_diff_bytes,
            "reduccion_porcentaje": sanitized.size_diff_percent,
            "md5": sanitized.after_exif.md5,
            "sha256": sanitized.after_exif.sha256,
            "etiquetas_restantes": sanitized.after_exif.exif_tag_count,
            "gps_eliminado": sanitized.after_exif.gps is None,
            "post_eof_restante_bytes": sanitized.after_trailing.trailing_size,
        }

    report: dict[str, Any] = {
        "herramienta": TOOL_VERSION,
        "fecha_generacion_utc": now_utc,
        "resumen_ejecutivo": {
            "archivo": filename,
            "veredicto_global": overall_level,
            "puntaje_global": overall_score,
            "riesgo_privacidad_dlp": exif.risk_level,
            "riesgo_amenaza_dfir": threat.threat_level,
        },
        "cadena_de_custodia": custody,
        "modulo_1_metadatos_gps": {
            "formato": exif.image_format,
            "dimensiones": f"{exif.width}x{exif.height}",
            "modo_color": exif.color_mode,
            "dispositivo": exif.device_display,
            "fecha_captura": exif.capture_date,
            "software": exif.software,
            "autor": exif.artist,
            "total_etiquetas": exif.exif_tag_count,
            "riesgo_privacidad": exif.risk_level,
            "puntaje_privacidad": exif.risk_score,
            "factores_riesgo": exif.risk_reasons,
            "gps": (
                {
                    "latitud": exif.gps.latitude,
                    "longitud": exif.gps.longitude,
                    "latitud_dms": exif.gps.latitude_dms,
                    "longitud_dms": exif.gps.longitude_dms,
                    "altitud_m": exif.gps.altitude_m,
                }
                if exif.gps
                else None
            ),
            "metadatos_completos": exif.all_metadata,
        },
        "modulo_2_threat_hunting": {
            "magic_bytes": {
                "extension_declarada": threat.magic.declared_extension,
                "formato_real": threat.magic.detected_format,
                "cabecera_hex": threat.magic.header_hex,
                "coincide": threat.magic.is_match,
                "suplantado": threat.magic.is_spoofed,
                "detalle": threat.magic.message,
            },
            "entropia_shannon": {
                "global": threat.entropy.global_entropy,
                "cabecera": threat.entropy.header_entropy,
                "cuerpo": threat.entropy.body_entropy,
                "post_eof": threat.entropy.trailing_entropy,
                "bloque_maximo": threat.entropy.max_block_entropy,
                "sospechosa": threat.entropy.suspicious_high_entropy,
                "estado": threat.entropy.status_label,
                "explicacion": threat.entropy.explanation,
            },
            "poliglotas_detectados": [
                {
                    "categoria": p.category,
                    "indicador": p.indicator,
                    "offset": p.offset,
                    "zona": p.zone,
                    "severidad": p.severity,
                }
                for p in threat.polyglots
            ],
            "iocs_detectados": [
                {
                    "categoria": i.category,
                    "indicador": i.indicator,
                    "offset": i.offset,
                    "zona": i.zone,
                    "severidad": i.severity,
                }
                for i in threat.iocs
            ],
            "metadatos_profundos": {
                "tiene_xmp": threat.deep_metadata.has_xmp,
                "chunks_png_texto": threat.deep_metadata.png_text_chunks,
                "campos_xmp": threat.deep_metadata.xmp_fields,
                "rastros_ia": threat.deep_metadata.ai_traces,
                "rastros_edicion": threat.deep_metadata.editing_traces,
            },
            "nivel_amenaza": threat.threat_level,
            "puntaje_amenaza": threat.threat_score,
            "motivos_amenaza": threat.threat_reasons,
        },
        "modulo_3_forense_esteganografia": {
            "analisis_post_eof": {
                "tipo_firma": eof.file_type,
                "marcador_esperado": eof.marker_name,
                "offset_fin_real": eof.eof_offset,
                "bytes_anexados": eof.trailing_size,
                "tiene_datos_anexados": eof.has_trailing_data,
                "firmas_detectadas": eof.detected_signatures,
            },
            "esteganografia_lsb": {
                "mensaje_detectado": lsb.found,
                "metodo": lsb.method,
                "confianza": lsb.confidence,
                "longitud_payload_bytes": lsb.payload_bytes_len,
                "mensaje_extraido": lsb.message,
                "proporcion_bits_1_rgb": list(lsb.lsb_ones_ratio_rgb),
            },
            "ela": (
                {
                    "calidad_jpeg": ela.jpeg_quality,
                    "escala_amplificacion": ela.scale_factor,
                    "error_medio": ela.mean_error,
                    "error_maximo": ela.max_error,
                    "desviacion_estandar": ela.std_error,
                    "porcentaje_pixeles_error_alto": ela.high_error_pct,
                    "interpretacion": ela.interpretation,
                }
                if ela
                else None
            ),
        },
    }
    return report


def build_forensic_report_json(
    filename: str,
    exif: ExifAnalysisResult,
    eof: TrailingDataResult,
    lsb: LSBExtractResult,
    threat: ThreatHuntingResult,
    ela: ELAResult | None = None,
    sanitized: SanitizationResult | None = None,
) -> str:
    """Serializa el reporte forense completo en JSON formateado UTF-8."""
    data = build_forensic_report_dict(
        filename=filename,
        exif=exif,
        eof=eof,
        lsb=lsb,
        threat=threat,
        ela=ela,
        sanitized=sanitized,
    )
    return json.dumps(data, ensure_ascii=False, indent=2)


def _esc(val: Any) -> str:
    """Escapa texto para inserción segura en HTML."""
    return html.escape(str(val if val is not None else "—"))


def _badge_color(level: str) -> str:
    return {
        "Crítico": "#dc2626",
        "Alto": "#ea580c",
        "Medio": "#d97706",
        "Bajo": "#059669",
    }.get(level, "#475569")


def build_forensic_report_html(
    filename: str,
    exif: ExifAnalysisResult,
    eof: TrailingDataResult,
    lsb: LSBExtractResult,
    threat: ThreatHuntingResult,
    ela: ELAResult | None = None,
    sanitized: SanitizationResult | None = None,
) -> str:
    """Genera un reporte forense HTML autónomo, limpio y optimizado para impresión a PDF."""
    data = build_forensic_report_dict(
        filename=filename,
        exif=exif,
        eof=eof,
        lsb=lsb,
        threat=threat,
        ela=ela,
        sanitized=sanitized,
    )
    resumen = data["resumen_ejecutivo"]
    verdict_color = _badge_color(resumen["veredicto_global"])

    # Filas de IOCs y Políglotas
    all_findings = threat.polyglots + threat.iocs
    if all_findings:
        ioc_rows = "".join(
            f"<tr><td>{_esc(f.severity)}</td><td>{_esc(f.category)}</td>"
            f"<td><code>{_esc(f.indicator)}</code></td><td>{_esc(f.offset)}</td><td>{_esc(f.zone)}</td></tr>"
            for f in all_findings
        )
    else:
        ioc_rows = '<tr><td colspan="5" style="color:#059669;">Sin políglotas ni IOCs sospechosos detectados.</td></tr>'

    # Filas de metadatos profundos (PNG + XMP)
    deep_items = {**threat.deep_metadata.png_text_chunks, **threat.deep_metadata.xmp_fields}
    if deep_items:
        deep_rows = "".join(
            f"<tr><td><code>{_esc(k)}</code></td><td>{_esc(v)}</td></tr>"
            for k, v in list(deep_items.items())[:40]
        )
    else:
        deep_rows = '<tr><td colspan="2">No se detectaron chunks PNG textuales ni metadatos XMP.</td></tr>'

    # Bloque de cadena de custodia sanitizada
    if sanitized is not None:
        san_custody_html = f"""
        <tr>
            <td><strong>Versión Sanitizada</strong></td>
            <td><code>{_esc(sanitized.output_filename)}</code></td>
            <td>{sanitized.after_exif.file_size_bytes:,} B ({-sanitized.size_diff_percent:+.1f}%)</td>
            <td><code>{_esc(sanitized.after_exif.md5)}</code></td>
            <td><code>{_esc(sanitized.after_exif.sha256)}</code></td>
        </tr>
        """
    else:
        san_custody_html = """
        <tr>
            <td><strong>Versión Sanitizada</strong></td>
            <td colspan="4" style="color:#64748b;">Aún no generada durante esta sesión (ejecuta el Módulo Sanitizador antes de exportar para incluir hashes verificados).</td>
        </tr>
        """

    gps_html = (
        f"<strong>{_esc(exif.gps.latitude)}, {_esc(exif.gps.longitude)}</strong> "
        f"({_esc(exif.gps.latitude_dms)} / {_esc(exif.gps.longitude_dms)})"
        if exif.gps
        else "No detectadas"
    )

    lsb_msg_html = (
        f'<div class="code-box">{_esc(lsb.message)}</div>'
        if (lsb.found and lsb.message)
        else "<p>No se extrajo ningún mensaje oculto mediante LSB.</p>"
    )

    ela_html = ""
    if ela is not None:
        ela_html = f"""
        <h3>Error Level Analysis (ELA · Calidad JPEG {ela.jpeg_quality}%)</h3>
        <table>
            <tr><th>Error Medio</th><th>Error Máximo</th><th>Desviación Estándar</th><th>Píxeles &gt; umbral</th></tr>
            <tr><td>{ela.mean_error}</td><td>{ela.max_error}</td><td>{ela.std_error}</td><td>{ela.high_error_pct}%</td></tr>
        </table>
        <p class="note">{_esc(ela.interpretation)}</p>
        """

    ai_list = ", ".join(threat.deep_metadata.ai_traces) if threat.deep_metadata.ai_traces else "Ninguno detectado"
    edit_list = ", ".join(threat.deep_metadata.editing_traces) if threat.deep_metadata.editing_traces else "Ninguno detectado"

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Reporte Forense ImgX-Ray — {_esc(filename)}</title>
<style>
    * {{ box-sizing: border-box; }}
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
        color: #0f172a;
        background: #f8fafc;
        margin: 0;
        padding: 24px;
        line-height: 1.5;
    }}
    .container {{
        max-width: 980px;
        margin: 0 auto;
        background: #ffffff;
        border: 1px solid #cbd5e1;
        border-radius: 10px;
        padding: 32px 38px;
    }}
    header {{
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        border-bottom: 2px solid #0f172a;
        padding-bottom: 16px;
        margin-bottom: 22px;
        gap: 16px;
    }}
    h1 {{ margin: 0 0 4px 0; font-size: 1.55rem; color: #0f172a; }}
    h2 {{
        font-size: 1.12rem;
        color: #0f172a;
        border-left: 4px solid #0284c7;
        padding-left: 10px;
        margin-top: 26px;
        margin-bottom: 12px;
    }}
    h3 {{ font-size: 0.98rem; color: #1e293b; margin: 16px 0 8px 0; }}
    .meta-sub {{ color: #475569; font-size: 0.88rem; margin: 0; }}
    .badge {{
        display: inline-block;
        padding: 6px 14px;
        border-radius: 999px;
        font-weight: 700;
        color: #ffffff;
        font-size: 0.85rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        background: {verdict_color};
    }}
    table {{
        width: 100%;
        border-collapse: collapse;
        margin: 10px 0 16px 0;
        font-size: 0.86rem;
    }}
    th, td {{
        border: 1px solid #cbd5e1;
        padding: 8px 10px;
        text-align: left;
        vertical-align: top;
        word-break: break-word;
    }}
    th {{ background: #f1f5f9; font-weight: 700; color: #1e293b; }}
    code {{
        font-family: Consolas, "Courier New", monospace;
        font-size: 0.82rem;
        background: #f1f5f9;
        padding: 2px 5px;
        border-radius: 4px;
    }}
    .code-box {{
        font-family: Consolas, "Courier New", monospace;
        font-size: 0.84rem;
        background: #0f172a;
        color: #e2e8f0;
        padding: 12px 14px;
        border-radius: 6px;
        white-space: pre-wrap;
        word-break: break-word;
    }}
    .grid-2 {{
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 14px;
    }}
    .kpi {{
        border: 1px solid #cbd5e1;
        border-radius: 8px;
        padding: 12px 14px;
        background: #f8fafc;
    }}
    .kpi-label {{ font-size: 0.78rem; color: #64748b; text-transform: uppercase; }}
    .kpi-value {{ font-size: 1.12rem; font-weight: 700; margin-top: 2px; }}
    .note {{ color: #334155; font-size: 0.88rem; }}
    footer {{
        margin-top: 30px;
        padding-top: 12px;
        border-top: 1px solid #cbd5e1;
        font-size: 0.8rem;
        color: #64748b;
        display: flex;
        justify-content: space-between;
    }}
    @media print {{
        body {{ background: #ffffff; padding: 0; }}
        .container {{ border: none; padding: 0; max-width: 100%; }}
        h2 {{ page-break-after: avoid; }}
        table {{ page-break-inside: auto; }}
        tr {{ page-break-inside: avoid; }}
    }}
</style>
</head>
<body>
<div class="container">
    <header>
        <div>
            <h1>Reporte Forense Digital (DFIR &amp; DLP)</h1>
            <p class="meta-sub">{_esc(TOOL_VERSION)} · Evidencia: <strong>{_esc(filename)}</strong></p>
            <p class="meta-sub">Fecha de generación (UTC): {_esc(data["fecha_generacion_utc"])}</p>
        </div>
        <div style="text-align:right;">
            <span class="badge">Veredicto: {_esc(resumen["veredicto_global"])}</span>
            <p class="meta-sub" style="margin-top:6px;">Puntaje global: <strong>{resumen["puntaje_global"]}/100</strong></p>
        </div>
    </header>

    <div class="grid-2">
        <div class="kpi">
            <div class="kpi-label">Riesgo Privacidad (DLP)</div>
            <div class="kpi-value">{_esc(exif.risk_level)} ({exif.risk_score}/100)</div>
        </div>
        <div class="kpi">
            <div class="kpi-label">Riesgo Amenaza Binaria (DFIR)</div>
            <div class="kpi-value">{_esc(threat.threat_level)} ({threat.threat_score}/100)</div>
        </div>
    </div>

    <h2>1. Cadena de Custodia (Hashes Criptográficos)</h2>
    <table>
        <tr><th>Estado</th><th>Archivo</th><th>Tamaño</th><th>MD5</th><th>SHA-256</th></tr>
        <tr>
            <td><strong>Evidencia Original</strong></td>
            <td><code>{_esc(filename)}</code></td>
            <td>{exif.file_size_bytes:,} B</td>
            <td><code>{_esc(exif.md5)}</code></td>
            <td><code>{_esc(exif.sha256)}</code></td>
        </tr>
        {san_custody_html}
    </table>

    <h2>2. Análisis de Metadatos EXIF, GPS y Privacidad</h2>
    <table>
        <tr><th>Campo</th><th>Valor</th><th>Campo</th><th>Valor</th></tr>
        <tr>
            <td>Formato / Color</td><td>{_esc(exif.image_format)} · {_esc(exif.color_mode)}</td>
            <td>Dimensiones</td><td>{exif.width} × {exif.height} px</td>
        </tr>
        <tr>
            <td>Dispositivo</td><td>{_esc(exif.device_display)}</td>
            <td>Fecha de captura</td><td>{_esc(exif.capture_date or "No disponible")}</td>
        </tr>
        <tr>
            <td>Software / Firmware</td><td>{_esc(exif.software or "No disponible")}</td>
            <td>Total etiquetas EXIF</td><td>{exif.exif_tag_count}</td>
        </tr>
        <tr>
            <td>Coordenadas GPS</td><td colspan="3">{gps_html}</td>
        </tr>
    </table>

    <h2>3. Threat Hunting y Análisis Binario</h2>
    <table>
        <tr><th>Indicador</th><th>Resultado</th></tr>
        <tr><td>Magic Bytes vs. Extensión</td><td><code>{_esc(threat.magic.header_hex)}</code> — {_esc(threat.magic.message)}</td></tr>
        <tr><td>Entropía de Shannon</td><td>Global: <strong>{threat.entropy.global_entropy:.4f}/8.0</strong> · Cabecera: {threat.entropy.header_entropy:.4f} · Cuerpo: {threat.entropy.body_entropy:.4f} · Post-EOF: {_esc(f"{threat.entropy.trailing_entropy:.4f}" if threat.entropy.trailing_entropy is not None else "N/A")} ({_esc(threat.entropy.status_label)})</td></tr>
        <tr><td>Datos Anexados Post-EOF</td><td>{eof.trailing_size:,} bytes tras {_esc(eof.marker_name)}</td></tr>
        <tr><td>Rastros de IA detectados</td><td>{_esc(ai_list)}</td></tr>
        <tr><td>Software de edición detectado</td><td>{_esc(edit_list)}</td></tr>
    </table>

    <h3>Políglotas e Indicadores de Compromiso (IOCs)</h3>
    <table>
        <tr><th>Severidad</th><th>Categoría</th><th>Indicador</th><th>Offset</th><th>Zona</th></tr>
        {ioc_rows}
    </table>

    <h3>Metadatos Profundos (PNG tEXt/iTXt/zTXt y XMP)</h3>
    <table>
        <tr><th>Etiqueta / Chunk</th><th>Valor</th></tr>
        {deep_rows}
    </table>

    <h2>4. Esteganografía LSB y Esteganálisis</h2>
    <p><strong>Estado LSB:</strong> {_esc(lsb.method)} · Confianza: {_esc(lsb.confidence)} · Proporción bits 1 (R/G/B): {lsb.lsb_ones_ratio_rgb[0]*100:.2f}% / {lsb.lsb_ones_ratio_rgb[1]*100:.2f}% / {lsb.lsb_ones_ratio_rgb[2]*100:.2f}%</p>
    {lsb_msg_html}
    {ela_html}

    <footer>
        <span>Generado localmente por {_esc(TOOL_VERSION)}</span>
        <span>Imprimir como PDF: Ctrl+P / Cmd+P</span>
    </footer>
</div>
</body>
</html>
"""
