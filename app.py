"""ImgX-Ray — Suite de Forense Digital (DFIR) y Prevención de Fuga de Datos (DLP).

Interfaz minimalista en Streamlit sobre los módulos forenses de core/.
"""

from __future__ import annotations

import html
import io
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st
from PIL import Image, ImageDraw

from core.batch_processor import BatchProcessResult, process_image_batch
from core.exif_analyzer import ExifAnalysisResult, analyze_exif
from core.forensics import TrailingDataResult, analyze_trailing_data
from core.reporting import (
    build_forensic_report_html,
    build_forensic_report_json,
    compute_overall_verdict,
)
from core.sanitizer import SanitizationResult, sanitize_image
from core.steganography import (
    LSBExtractResult,
    calculate_lsb_capacity,
    detect_and_extract_lsb,
    embed_lsb_message,
)
from core.steganalysis import compute_ela, extract_rgb_bit_planes
from core.threat_hunting import ThreatHuntingResult, analyze_threat_hunting
from generar_pruebas import SAMPLES_DIR, generate_all_samples


# ---------------------------------------------------------------------------
# Configuración de página y sistema de diseño (Linear / Vercel / GitHub)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="ImgX-Ray — Auditoría Forense de Imágenes",
    layout="wide",
    initial_sidebar_state="expanded",
)

MINIMAL_DARK_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

    :root {
        --bg-base: #0D0E11;
        --bg-surface: #14161A;
        --bg-surface-hover: #1A1D23;
        --border-subtle: #262930;
        --text-primary: #F3F4F6;
        --text-secondary: #9CA3AF;
        --accent-bone: #E5E7EB;
        --accent-slate: #3B82F6;
        --sem-high-fg: #EF4444;
        --sem-high-bg: #2A1517;
        --sem-med-fg: #F59E0B;
        --sem-med-bg: #292013;
        --sem-low-fg: #10B981;
        --sem-low-bg: #11241E;
        --radius: 6px;
        --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
        --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }

    /* Ocultar chrome de Streamlit (menú hamburguesa, footer, barra superior decorativa) */
    #MainMenu { visibility: hidden; display: none !important; }
    footer { visibility: hidden; display: none !important; }
    div[data-testid="stDecoration"] { visibility: hidden; display: none !important; }
    div[data-testid="stToolbar"] { visibility: hidden; display: none !important; }
    div[data-testid="stStatusWidget"] { visibility: hidden; display: none !important; }
    header[data-testid="stHeader"] {
        background-color: #0D0E11 !important;
        border-bottom: none !important;
        height: 2.25rem !important;
    }

    /* Lienzo base y tipografía */
    html, body, .stApp {
        background-color: var(--bg-base) !important;
        color: var(--text-primary) !important;
        font-family: var(--font-sans) !important;
    }

    .block-container {
        padding-top: 1.4rem !important;
        padding-bottom: 2.5rem !important;
        max-width: 1280px;
    }

    h1, h2, h3, h4, h5, h6, p, li, label, span, div {
        font-family: var(--font-sans);
    }

    code, pre, .mono-text, .mono-block {
        font-family: var(--font-mono) !important;
    }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background-color: var(--bg-surface) !important;
        border-right: 1px solid var(--border-subtle) !important;
    }
    section[data-testid="stSidebar"] .block-container {
        padding-top: 1.5rem !important;
    }
    .sidebar-brand {
        font-size: 1rem;
        font-weight: 600;
        color: var(--text-primary);
        letter-spacing: -0.015em;
        margin: 0 0 0.15rem 0;
    }
    .sidebar-sub {
        font-size: 0.78rem;
        color: var(--text-secondary);
        margin: 0 0 1rem 0;
    }
    .sidebar-section-label {
        font-size: 0.72rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--text-secondary);
        margin: 1.1rem 0 0.5rem 0;
    }

    /* Encabezado principal compacto */
    .app-header {
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 0.75rem;
        padding-bottom: 0.85rem;
        margin-bottom: 1.15rem;
        border-bottom: 1px solid var(--border-subtle);
    }
    .app-header-left {
        display: flex;
        align-items: baseline;
        flex-wrap: wrap;
        gap: 0.85rem;
    }
    .app-title {
        font-size: 1.35rem;
        font-weight: 600;
        color: var(--text-primary);
        letter-spacing: -0.025em;
        margin: 0;
    }
    .app-subtitle {
        font-size: 0.875rem;
        color: var(--text-secondary);
        margin: 0;
    }
    .app-file-pill {
        font-family: var(--font-mono);
        font-size: 0.76rem;
        color: var(--text-secondary);
        background-color: var(--bg-surface);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius);
        padding: 0.22rem 0.6rem;
    }

    /* Títulos de sección limpios */
    .section-title {
        font-size: 0.96rem;
        font-weight: 600;
        color: var(--text-primary);
        letter-spacing: -0.01em;
        margin: 1.25rem 0 0.5rem 0;
    }
    .section-desc {
        font-size: 0.83rem;
        color: var(--text-secondary);
        margin: 0 0 0.85rem 0;
    }

    /* Tarjetas planas */
    .surface-card {
        background-color: var(--bg-surface);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius);
        padding: 1rem 1.1rem;
        margin-bottom: 0.85rem;
    }
    .surface-card h4 {
        font-size: 0.9rem;
        font-weight: 600;
        color: var(--text-primary);
        margin: 0 0 0.35rem 0;
    }
    .surface-card p {
        font-size: 0.82rem;
        color: var(--text-secondary);
        margin: 0;
        line-height: 1.5;
    }

    /* Badges semánticos apagados (solo para estado) */
    .status-row {
        background-color: var(--bg-surface);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius);
        padding: 0.9rem 1.1rem;
        margin-bottom: 1rem;
    }
    .status-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 0.6rem;
    }
    .status-label {
        font-size: 0.78rem;
        font-weight: 500;
        color: var(--text-secondary);
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .status-badge {
        display: inline-flex;
        align-items: center;
        padding: 0.18rem 0.58rem;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.02em;
    }
    .badge-high {
        color: var(--sem-high-fg);
        background-color: var(--sem-high-bg);
        border: 1px solid #4A2024;
    }
    .badge-medium {
        color: var(--sem-med-fg);
        background-color: var(--sem-med-bg);
        border: 1px solid #4A371A;
    }
    .badge-low {
        color: var(--sem-low-fg);
        background-color: var(--sem-low-bg);
        border: 1px solid #1C3D32;
    }
    .status-score {
        font-family: var(--font-mono);
        font-size: 0.82rem;
        color: var(--text-secondary);
    }
    .status-reasons {
        margin: 0.65rem 0 0 1.05rem;
        padding: 0;
        color: var(--text-secondary);
        font-size: 0.84rem;
        line-height: 1.55;
    }
    .status-reasons li {
        margin-bottom: 0.2rem;
    }

    /* Bloques monoespaciados (hashes, magic bytes, payloads) */
    .mono-block {
        background-color: var(--bg-surface);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius);
        padding: 0.65rem 0.85rem;
        font-size: 0.8rem;
        color: var(--text-primary);
        overflow-x: auto;
        white-space: pre-wrap;
        word-break: break-all;
        margin-bottom: 0.75rem;
    }
    .kv-mono {
        display: grid;
        grid-template-columns: 72px 1fr;
        gap: 0.35rem 0.75rem;
        background-color: var(--bg-surface);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius);
        padding: 0.65rem 0.85rem;
        margin-top: 0.6rem;
        font-size: 0.76rem;
    }
    .kv-key {
        color: var(--text-secondary);
        font-weight: 500;
    }
    .kv-val {
        font-family: var(--font-mono);
        color: var(--text-primary);
        word-break: break-all;
    }

    /* Métricas planas */
    div[data-testid="stMetric"] {
        background-color: var(--bg-surface);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius);
        padding: 0.7rem 0.9rem;
        box-shadow: none !important;
    }
    div[data-testid="stMetricLabel"] {
        color: var(--text-secondary) !important;
        font-size: 0.76rem !important;
        font-weight: 500 !important;
    }
    div[data-testid="stMetricValue"] {
        color: var(--text-primary) !important;
        font-size: 1.25rem !important;
        font-weight: 600 !important;
    }
    div[data-testid="stMetricDelta"] {
        font-size: 0.76rem !important;
    }

    /* Botones sobrios (primario blanco hueso con texto oscuro, secundario plano) */
    .stButton > button,
    .stDownloadButton > button {
        border-radius: var(--radius) !important;
        font-size: 0.84rem !important;
        font-weight: 500 !important;
        box-shadow: none !important;
        transition: background-color 0.12s ease, border-color 0.12s ease;
    }
    .stButton > button[kind="primary"],
    .stDownloadButton > button[kind="primary"] {
        background-color: var(--accent-bone) !important;
        color: #0D0E11 !important;
        border: 1px solid var(--accent-bone) !important;
    }
    .stButton > button[kind="primary"]:hover,
    .stDownloadButton > button[kind="primary"]:hover {
        background-color: #FFFFFF !important;
        border-color: #FFFFFF !important;
        color: #0D0E11 !important;
    }
    .stButton > button[kind="secondary"],
    .stDownloadButton > button[kind="secondary"] {
        background-color: var(--bg-surface) !important;
        color: var(--text-primary) !important;
        border: 1px solid var(--border-subtle) !important;
    }
    .stButton > button[kind="secondary"]:hover,
    .stDownloadButton > button[kind="secondary"]:hover {
        background-color: var(--bg-surface-hover) !important;
        border-color: #3A3F4B !important;
    }

    /* Pestañas estilo subrayado limpio (Vercel / Linear) */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.25rem;
        border-bottom: 1px solid var(--border-subtle);
        padding-bottom: 0;
        background: transparent;
    }
    .stTabs [data-baseweb="tab"] {
        background: transparent !important;
        border: none !important;
        border-bottom: 2px solid transparent !important;
        border-radius: 0 !important;
        padding: 0.55rem 0.9rem !important;
        color: var(--text-secondary) !important;
        font-size: 0.85rem !important;
        font-weight: 500 !important;
    }
    .stTabs [data-baseweb="tab"]:hover {
        color: var(--text-primary) !important;
    }
    .stTabs [aria-selected="true"] {
        color: var(--text-primary) !important;
        border-bottom: 2px solid var(--accent-bone) !important;
        background: transparent !important;
    }
    .stTabs [data-baseweb="tab-highlight"] {
        display: none !important;
    }

    /* Expanders y contenedores de datos */
    div[data-testid="stExpander"] {
        background-color: var(--bg-surface);
        border: 1px solid var(--border-subtle) !important;
        border-radius: var(--radius) !important;
    }
    div[data-testid="stExpander"] summary {
        font-size: 0.84rem;
        font-weight: 500;
        color: var(--text-primary);
    }

    div[data-testid="stDataFrame"] {
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius);
        overflow: hidden;
    }

    /* File uploader */
    div[data-testid="stFileUploader"] section {
        background-color: var(--bg-base) !important;
        border: 1px dashed var(--border-subtle) !important;
        border-radius: var(--radius) !important;
    }

    /* Alertas nativas de Streamlit con estética mate y sobria */
    div[data-testid="stAlert"] {
        border-radius: var(--radius) !important;
        border: 1px solid var(--border-subtle) !important;
        background-color: var(--bg-surface) !important;
        color: var(--text-primary) !important;
        font-size: 0.84rem !important;
        box-shadow: none !important;
    }

    hr {
        border-color: var(--border-subtle) !important;
        margin: 1.2rem 0 !important;
    }
</style>
"""
st.markdown(MINIMAL_DARK_CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Utilidades de formato y análisis cacheado
# ---------------------------------------------------------------------------
def format_bytes(num_bytes: int) -> str:
    """Formatea un tamaño en bytes a B, KB o MB."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.2f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def badge_html(level: str, text: str | None = None) -> str:
    """Devuelve un badge semántico apagado para estados de riesgo."""
    cls = {
        "Crítico": "badge-high",
        "Alto": "badge-high",
        "Suplantado": "badge-high",
        "Sospechosa": "badge-high",
        "Medio": "badge-medium",
        "Bajo": "badge-low",
        "Limpio": "badge-low",
        "Coincide": "badge-low",
    }.get(level, "badge-low")
    label = html.escape(text or level)
    return f'<span class="status-badge {cls}">{label}</span>'


def render_status_panel(title: str, level: str, score: int, reasons: list[str], extra: str = "") -> None:
    """Renderiza una tarjeta de estado plana con badge semántico apagado."""
    reasons_li = "".join(f"<li>{html.escape(r)}</li>" for r in reasons)
    extra_html = f'<span class="status-score">{html.escape(extra)}</span>' if extra else ""
    st.markdown(
        f"""
        <div class="status-row">
            <div class="status-header">
                <div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap;">
                    <span class="status-label">{html.escape(title)}</span>
                    {badge_html(level)}
                    <span class="status-score">{score}/100</span>
                </div>
                {extra_html}
            </div>
            <ul class="status-reasons">{reasons_li}</ul>
        </div>
        """,
        unsafe_allow_html=True,
    )


def create_clean_demo_canvas() -> bytes:
    """Crea un lienzo PNG sintético limpio para el Laboratorio."""
    img = Image.new("RGB", (720, 440), (13, 14, 17))
    draw = ImageDraw.Draw(img)
    for x in range(0, 720, 40):
        draw.line([(x, 0), (x, 440)], fill=(24, 27, 34), width=1)
    for y in range(0, 440, 40):
        draw.line([(0, y), (720, y)], fill=(24, 27, 34), width=1)
    draw.rounded_rectangle((48, 48, 672, 392), radius=8, fill=(20, 22, 26), outline=(58, 63, 75), width=2)
    draw.text((80, 92), "IMGX-RAY // LIENZO LIMPIO PARA DEMO LSB", fill=(243, 244, 246))
    draw.text((80, 132), "Imagen portadora generada automaticamente en memoria.", fill=(156, 163, 175))
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue()


@st.cache_data(show_spinner=False)
def run_full_audit(
    raw_bytes: bytes, filename: str
) -> tuple[ExifAnalysisResult, TrailingDataResult, LSBExtractResult, ThreatHuntingResult]:
    """Ejecuta y cachea el análisis completo DFIR y DLP para una imagen."""
    exif_res = analyze_exif(raw_bytes)
    eof_res = analyze_trailing_data(raw_bytes)
    lsb_res = detect_and_extract_lsb(raw_bytes)
    threat_res = analyze_threat_hunting(
        raw_bytes=raw_bytes,
        filename=filename,
        trailing=eof_res,
        existing_exif_metadata=exif_res.all_metadata,
    )
    return exif_res, eof_res, lsb_res, threat_res


# ---------------------------------------------------------------------------
# Barra lateral: Carga de archivo y muestras de prueba
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown('<p class="sidebar-brand">ImgX-Ray</p>', unsafe_allow_html=True)
    st.markdown('<p class="sidebar-sub">Forense Digital (DFIR) y DLP</p>', unsafe_allow_html=True)

    st.markdown('<p class="sidebar-section-label">Archivo de evidencia</p>', unsafe_allow_html=True)
    uploaded_file = st.file_uploader(
        "Subir imagen",
        type=["jpg", "jpeg", "png"],
        label_visibility="collapsed",
        help="Formatos admitidos: JPG, JPEG y PNG (hasta 50 MB).",
    )

    if uploaded_file is not None:
        st.session_state["active_bytes"] = uploaded_file.getvalue()
        st.session_state["active_name"] = uploaded_file.name
        st.session_state["active_source"] = "Archivo subido"

    st.markdown('<p class="sidebar-section-label">Muestras de prueba</p>', unsafe_allow_html=True)
    exif_sample_path = SAMPLES_DIR / "foto_la_paz_exif_gps.jpg"
    lsb_sample_path = SAMPLES_DIR / "evidencia_lsb_secreto.png"
    polyglot_sample_path = SAMPLES_DIR / "poliglota_threat_hunting.jpg"

    samples_ready = exif_sample_path.exists() and lsb_sample_path.exists() and polyglot_sample_path.exists()
    if not samples_ready:
        if st.button("Generar muestras de prueba", width="stretch"):
            generate_all_samples()
            st.rerun()
    else:
        if st.button("Muestra 1: EXIF + GPS (La Paz)", width="stretch"):
            st.session_state["active_bytes"] = exif_sample_path.read_bytes()
            st.session_state["active_name"] = exif_sample_path.name
            st.session_state["active_source"] = "Muestra local"
            st.rerun()

        if st.button("Muestra 2: Secreto LSB", width="stretch"):
            st.session_state["active_bytes"] = lsb_sample_path.read_bytes()
            st.session_state["active_name"] = lsb_sample_path.name
            st.session_state["active_source"] = "Muestra local"
            st.rerun()

        if st.button("Muestra 3: Políglota + IOCs", width="stretch"):
            st.session_state["active_bytes"] = polyglot_sample_path.read_bytes()
            st.session_state["active_name"] = polyglot_sample_path.name
            st.session_state["active_source"] = "Muestra local"
            st.rerun()

    if "active_bytes" in st.session_state:
        st.markdown('<p class="sidebar-section-label">Sesión activa</p>', unsafe_allow_html=True)
        st.markdown(
            f'<div class="mono-block" style="margin-bottom:0.5rem;">{html.escape(st.session_state["active_name"])}</div>',
            unsafe_allow_html=True,
        )
        st.caption(f"Origen: {st.session_state.get('active_source', 'N/A')}")
        if st.button("Limpiar sesión", width="stretch"):
            for key in (
                "active_bytes",
                "active_name",
                "active_source",
                "sanitized_result",
                "sanitized_for_hash",
                "last_ela_result",
                "last_ela_for_hash",
            ):
                st.session_state.pop(key, None)
            st.rerun()

    st.divider()
    st.caption("Procesamiento local en memoria. Ninguna imagen se envía a servicios externos.")


# ---------------------------------------------------------------------------
# Encabezado compacto (una línea)
# ---------------------------------------------------------------------------
active_bytes: bytes | None = st.session_state.get("active_bytes")
active_name: str = st.session_state.get("active_name", "imagen.png")

file_pill_html = (
    f'<span class="app-file-pill">{html.escape(active_name)}</span>'
    if active_bytes is not None
    else '<span class="app-file-pill">Sin archivo activo</span>'
)

st.markdown(
    f"""
    <div class="app-header">
        <div class="app-header-left">
            <h1 class="app-title">ImgX-Ray</h1>
            <p class="app-subtitle">Análisis forense digital (DFIR), esteganálisis y prevención de fuga de datos (DLP) en imágenes.</p>
        </div>
        {file_pill_html}
    </div>
    """,
    unsafe_allow_html=True,
)


exif_result: ExifAnalysisResult | None = None
eof_result: TrailingDataResult | None = None
lsb_result: LSBExtractResult | None = None
threat_result: ThreatHuntingResult | None = None

if active_bytes is not None:
    try:
        exif_result, eof_result, lsb_result, threat_result = run_full_audit(active_bytes, active_name)
    except Exception as exc:
        st.error(f"No se pudo procesar la imagen cargada: {exc}")
        active_bytes = None


# ---------------------------------------------------------------------------
# Navegación principal (texto limpio y directo)
# ---------------------------------------------------------------------------
tab_exif, tab_threat, tab_forensics, tab_sanitizer, tab_batch = st.tabs(
    [
        "Análisis Individual",
        "Threat Hunting",
        "Esteganálisis y Laboratorio",
        "Sanitización y Reporte",
        "Auditoría por Lotes",
    ]
)


# ===========================================================================
# PESTAÑA 1: ANÁLISIS INDIVIDUAL (METADATOS Y GPS EXIF)
# ===========================================================================
with tab_exif:
    if active_bytes is None or exif_result is None or threat_result is None or eof_result is None or lsb_result is None:
        st.info("Carga una imagen en la barra lateral o selecciona una muestra de prueba para comenzar el análisis.")
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            st.markdown(
                """
                <div class="surface-card">
                    <h4>Metadatos y GPS</h4>
                    <p>Extracción de EXIF, conversión de coordenadas a decimal, mapa interactivo y evaluación de riesgo DLP.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                """
                <div class="surface-card">
                    <h4>Threat Hunting</h4>
                    <p>Validación de Magic Bytes, entropía de Shannon por zonas, escáner de IOCs, políglotas y trazas XMP/IA.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c3:
            st.markdown(
                """
                <div class="surface-card">
                    <h4>Esteganálisis</h4>
                    <p>Detección post-EOF (EOI/IEND), extracción LSB, Error Level Analysis (ELA) y planos de bits R/G/B.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c4:
            st.markdown(
                """
                <div class="surface-card">
                    <h4>Custodia y Lotes</h4>
                    <p>Sanitización verificada, hashes MD5/SHA-256, reportes HTML/JSON y procesamiento masivo en ZIP.</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
    else:
        overall_level, overall_score = compute_overall_verdict(exif_result, eof_result, lsb_result, threat_result)
        render_status_panel(
            title="Riesgo de Privacidad (DLP)",
            level=exif_result.risk_level,
            score=exif_result.risk_score,
            reasons=exif_result.risk_reasons,
            extra=f"Veredicto global DFIR: {overall_level} ({overall_score}/100)",
        )

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Formato", f"{exif_result.image_format} ({exif_result.color_mode})")
        m2.metric("Dimensiones", f"{exif_result.width} x {exif_result.height} px")
        m3.metric("Tamaño", format_bytes(exif_result.file_size_bytes))
        m4.metric("Etiquetas EXIF", f"{exif_result.exif_tag_count}")

        col_img, col_table = st.columns([1, 1.45], gap="large")

        with col_img:
            st.markdown('<p class="section-title">Vista previa y huella criptográfica</p>', unsafe_allow_html=True)
            st.image(active_bytes, caption=active_name, width="stretch")
            st.markdown(
                f"""
                <div class="kv-mono">
                    <span class="kv-key">MD5</span><span class="kv-val">{html.escape(exif_result.md5)}</span>
                    <span class="kv-key">SHA-256</span><span class="kv-val">{html.escape(exif_result.sha256)}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )

        with col_table:
            st.markdown('<p class="section-title">Resumen de metadatos</p>', unsafe_allow_html=True)
            summary_rows = [
                {"Campo": "Modelo de dispositivo", "Valor": exif_result.device_display},
                {"Campo": "Fecha de captura", "Valor": exif_result.capture_date or "No disponible"},
                {"Campo": "Software / Firmware", "Valor": exif_result.software or "No disponible"},
                {"Campo": "Dimensiones", "Valor": f"{exif_result.width} x {exif_result.height} px"},
                {"Campo": "Formato y color", "Valor": f"{exif_result.image_format} / {exif_result.color_mode}"},
                {"Campo": "Autor / Copyright", "Valor": exif_result.artist or "No disponible"},
                {
                    "Campo": "Coordenadas GPS",
                    "Valor": (
                        f"{exif_result.gps.latitude:.6f}, {exif_result.gps.longitude:.6f}"
                        if exif_result.gps
                        else "No detectadas"
                    ),
                },
            ]
            st.dataframe(pd.DataFrame(summary_rows), width="stretch", hide_index=True)

        st.divider()

        st.markdown('<p class="section-title">Geolocalización GPS</p>', unsafe_allow_html=True)
        if exif_result.gps is not None:
            g1, g2, g3 = st.columns(3)
            g1.metric("Latitud", f"{exif_result.gps.latitude:.6f}", exif_result.gps.latitude_dms)
            g2.metric("Longitud", f"{exif_result.gps.longitude:.6f}", exif_result.gps.longitude_dms)
            alt_text = f"{exif_result.gps.altitude_m:.1f} m" if exif_result.gps.altitude_m is not None else "No registrada"
            g3.metric("Altitud", alt_text)

            st.markdown(
                f'<div class="mono-block">Decimal: {exif_result.gps.latitude:.6f}, {exif_result.gps.longitude:.6f}  |  DMS: {html.escape(exif_result.gps.latitude_dms)} / {html.escape(exif_result.gps.longitude_dms)}</div>',
                unsafe_allow_html=True,
            )

            map_df = pd.DataFrame([{"lat": exif_result.gps.latitude, "lon": exif_result.gps.longitude}])
            st.map(map_df, zoom=13)
            st.caption(
                f"Referencia externa: "
                f"[OpenStreetMap](https://www.openstreetmap.org/?mlat={exif_result.gps.latitude}&mlon={exif_result.gps.longitude}#map=15/{exif_result.gps.latitude}/{exif_result.gps.longitude})"
            )
        else:
            st.markdown(
                f'<div class="status-row">{badge_html("Limpio", "Sin GPS")} <span style="margin-left:0.5rem;font-size:0.84rem;color:#9CA3AF;">No se encontraron coordenadas de geolocalización en el archivo.</span></div>',
                unsafe_allow_html=True,
            )

        with st.expander(f"Tabla completa de metadatos EXIF ({exif_result.exif_tag_count} etiquetas)", expanded=False):
            if exif_result.all_metadata:
                full_df = pd.DataFrame(
                    [{"Etiqueta": k, "Valor": v} for k, v in sorted(exif_result.all_metadata.items())]
                )
                st.dataframe(full_df, width="stretch", hide_index=True)
            else:
                st.caption("La imagen no contiene etiquetas EXIF adicionales.")


# ===========================================================================
# PESTAÑA 2: THREAT HUNTING Y ANÁLISIS BINARIO
# ===========================================================================
with tab_threat:
    if active_bytes is None or threat_result is None:
        st.info("Carga una imagen o selecciona la Muestra 3 (Políglota + IOCs) para ejecutar el análisis binario y de Threat Hunting.")
    else:
        render_status_panel(
            title="Nivel de Amenaza Binaria (DFIR)",
            level=threat_result.threat_level,
            score=threat_result.threat_score,
            reasons=threat_result.threat_reasons,
        )

        # 1. Verificación de Magic Bytes
        st.markdown('<p class="section-title">Verificación de Magic Bytes</p>', unsafe_allow_html=True)
        mb = threat_result.magic
        mb1, mb2, mb3 = st.columns(3)
        mb1.metric("Extensión declarada", mb.declared_extension)
        mb2.metric("Firma binaria real", mb.detected_format)
        mb3.metric("Estado de firma", "Coincide" if mb.is_match else "Suplantado")

        mb_badge = badge_html("Coincide", "Integridad válida") if mb.is_match else badge_html("Suplantado", "Extensión suplantada")
        st.markdown(
            f"""
            <div class="status-row">
                <div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap;margin-bottom:0.5rem;">
                    {mb_badge}
                    <span style="font-size:0.84rem;color:#9CA3AF;">{html.escape(mb.message)}</span>
                </div>
                <div class="mono-block" style="margin-bottom:0;">Magic Bytes (16 B): {html.escape(mb.header_hex)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.divider()

        # 2. Entropía de Shannon
        st.markdown('<p class="section-title">Entropía de Shannon (0.0 – 8.0)</p>', unsafe_allow_html=True)
        ent = threat_result.entropy
        en1, en2, en3, en4 = st.columns(4)
        en1.metric("Entropía global", f"{ent.global_entropy:.4f}")
        en2.metric("Cabecera", f"{ent.header_entropy:.4f}")
        en3.metric("Cuerpo", f"{ent.body_entropy:.4f}")
        en4.metric(
            "Zona Post-EOF",
            f"{ent.trailing_entropy:.4f}" if ent.trailing_entropy is not None else "N/A",
            delta="Superior a 7.5" if (ent.trailing_entropy is not None and ent.trailing_entropy > 7.5) else None,
            delta_color="inverse",
        )

        ent_level = "Alto" if ent.suspicious_high_entropy else ("Medio" if ent.global_entropy > 7.5 else "Bajo")
        st.markdown(
            f"""
            <div class="status-row">
                <div style="display:flex;align-items:center;gap:0.65rem;flex-wrap:wrap;">
                    {badge_html(ent_level, ent.status_label)}
                    <span style="font-size:0.84rem;color:#9CA3AF;">{html.escape(ent.explanation)}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.progress(min(ent.global_entropy / 8.0, 1.0))

        if len(ent.block_entropies) > 1:
            with st.expander("Perfil de entropía por bloques", expanded=False):
                ent_df = pd.DataFrame(
                    {
                        "Entropía": ent.block_entropies,
                        "Umbral (7.5)": [7.5] * len(ent.block_entropies),
                    }
                )
                st.line_chart(ent_df, height=220)

        st.divider()

        # 3. Escáner de IOCs y Políglotas
        st.markdown('<p class="section-title">Escáner de políglotas e IOCs</p>', unsafe_allow_html=True)
        ic1, ic2, ic3 = st.columns(3)
        ic1.metric("Archivos políglotas", f"{len(threat_result.polyglots)}")
        ic2.metric("IOCs detectados", f"{len(threat_result.iocs)}")
        crit_count = sum(1 for item in (threat_result.polyglots + threat_result.iocs) if item.severity == "Crítica")
        ic3.metric("Hallazgos críticos", f"{crit_count}")

        all_findings = threat_result.polyglots + threat_result.iocs
        if all_findings:
            ioc_df = pd.DataFrame(
                [
                    {
                        "Severidad": f.severity,
                        "Categoría": f.category,
                        "Indicador": f.indicator,
                        "Offset (B)": f.offset,
                        "Zona": f.zone,
                    }
                    for f in all_findings
                ]
            )
            st.dataframe(ioc_df, width="stretch", hide_index=True)
        else:
            st.markdown(
                f'<div class="status-row">{badge_html("Limpio", "Sin hallazgos")} <span style="margin-left:0.5rem;font-size:0.84rem;color:#9CA3AF;">No se detectaron firmas políglotas ni cadenas IOC sospechosas.</span></div>',
                unsafe_allow_html=True,
            )

        st.divider()

        # 4. Metadatos Profundos (PNG tEXt/iTXt/zTXt y XMP)
        st.markdown('<p class="section-title">Metadatos profundos (PNG y XMP)</p>', unsafe_allow_html=True)
        dm = threat_result.deep_metadata
        d1, d2, d3 = st.columns(3)
        d1.metric("Chunks PNG de texto", f"{len(dm.png_text_chunks)}")
        d2.metric("Campos XMP", f"{len(dm.xmp_fields)}" if dm.has_xmp else "0")
        d3.metric("Trazas IA / Edición", f"{len(dm.ai_traces)} IA / {len(dm.editing_traces)} Edición")

        if dm.ai_traces or dm.editing_traces:
            trace_lines: list[str] = []
            if dm.ai_traces:
                trace_lines.append(f"Rastros de generación o procedencia IA: {', '.join(dm.ai_traces)}")
            if dm.editing_traces:
                trace_lines.append(f"Software de edición detectado: {', '.join(dm.editing_traces)}")
            render_status_panel(
                title="Rastros de origen y edición",
                level="Medio",
                score=len(dm.ai_traces) * 20 + len(dm.editing_traces) * 10,
                reasons=trace_lines,
            )

        combined_deep = {**dm.png_text_chunks, **dm.xmp_fields}
        with st.expander(f"Ver metadatos profundos extraídos ({len(combined_deep)} registros)", expanded=False):
            if combined_deep:
                deep_df = pd.DataFrame(
                    [{"Origen / Etiqueta": k, "Contenido": v} for k, v in combined_deep.items()]
                )
                st.dataframe(deep_df, width="stretch", hide_index=True)
            else:
                st.caption("No se encontraron chunks PNG textuales (tEXt, iTXt, zTXt) ni paquetes XMP.")


# ===========================================================================
# PESTAÑA 3: ESTEGANÁLISIS Y LABORATORIO
# ===========================================================================
with tab_forensics:
    sub_scanner, sub_steg, sub_lab = st.tabs(
        [
            "Post-EOF y LSB",
            "ELA y Planos de Bits",
            "Laboratorio",
        ]
    )

    # --- Sub-pestaña 1: Escáner Post-EOF y LSB ---
    with sub_scanner:
        if active_bytes is None or eof_result is None or lsb_result is None:
            st.info("Carga una imagen en la barra lateral para analizar el marcador de fin de archivo (EOI/IEND) y buscar mensajes ocultos LSB.")
        else:
            st.markdown('<p class="section-title">Datos anexados después de EOF (EOI / IEND)</p>', unsafe_allow_html=True)
            e1, e2, e3, e4 = st.columns(4)
            e1.metric("Firma", eof_result.file_type)
            e2.metric("Marcador", eof_result.marker_name)
            e3.metric(
                "Offset real de fin",
                f"{eof_result.eof_offset:,} B" if eof_result.eof_offset is not None else "No hallado",
            )
            e4.metric("Bytes anexados", f"{eof_result.trailing_size:,} B")

            if eof_result.has_trailing_data:
                render_status_panel(
                    title="Anomalía Post-EOF",
                    level="Alto",
                    score=80,
                    reasons=[
                        f"Se detectaron {eof_result.trailing_size:,} bytes después del marcador {eof_result.marker_name}.",
                        *[f"Firma detectada: {sig}" for sig in eof_result.detected_signatures],
                    ],
                )

                with st.expander("Inspección de payload anexado (ASCII y volcado hexadecimal)", expanded=False):
                    c_ascii, c_hex = st.columns(2)
                    with c_ascii:
                        st.caption("Vista previa ASCII / UTF-8")
                        st.code(eof_result.ascii_preview or "(Sin caracteres imprimibles)", language="text")
                    with c_hex:
                        st.caption("Volcado hexadecimal (primeros 512 bytes)")
                        st.code(eof_result.hexdump_preview, language="text")

                st.download_button(
                    label="Descargar bytes anexados (.bin)",
                    data=eof_result.trailing_bytes,
                    file_name=f"{Path(active_name).stem}_trailing_payload.bin",
                    mime="application/octet-stream",
                )
            else:
                st.markdown(
                    f'<div class="status-row">{badge_html("Limpio", "Estructura limpia")} <span style="margin-left:0.5rem;font-size:0.84rem;color:#9CA3AF;">No existen datos anexados después de {html.escape(eof_result.marker_name)}.</span></div>',
                    unsafe_allow_html=True,
                )

            if eof_result.structure_notes:
                with st.expander("Detalles estructurales del contenedor", expanded=False):
                    for note in eof_result.structure_notes:
                        st.caption(f"- {note}")

            st.divider()

            st.markdown('<p class="section-title">Detector y extractor LSB (Least Significant Bit)</p>', unsafe_allow_html=True)
            l1, l2, l3 = st.columns(3)
            l1.metric("Estado LSB", "Mensaje detectado" if lsb_result.found else "Sin hallazgos")
            l2.metric("Confianza", lsb_result.confidence)
            l3.metric("Capacidad máxima", format_bytes(lsb_result.max_capacity_bytes))

            if lsb_result.found and lsb_result.message is not None:
                st.markdown(
                    f'<div class="status-row">{badge_html("Alto", "Payload LSB extraído")} <span style="margin-left:0.5rem;font-size:0.84rem;color:#9CA3AF;">Método: {html.escape(lsb_result.method)} ({lsb_result.payload_bytes_len} bytes)</span></div>',
                    unsafe_allow_html=True,
                )
                st.markdown(
                    f'<div class="mono-block">{html.escape(lsb_result.message)}</div>',
                    unsafe_allow_html=True,
                )
                st.caption(lsb_result.notes)
            else:
                st.markdown(
                    f'<div class="status-row">{badge_html("Limpio", "Sin mensaje LSB")} <span style="margin-left:0.5rem;font-size:0.84rem;color:#9CA3AF;">{html.escape(lsb_result.notes)}</span></div>',
                    unsafe_allow_html=True,
                )

    # --- Sub-pestaña 2: Esteganálisis Avanzado (ELA + Bit-Plane Slicing) ---
    with sub_steg:
        if active_bytes is None or exif_result is None:
            st.info("Carga una imagen en la barra lateral para ejecutar Error Level Analysis (ELA) y visualizar los planos de bits R, G y B.")
        else:
            st.markdown('<p class="section-title">ELA — Error Level Analysis</p>', unsafe_allow_html=True)
            st.markdown(
                '<p class="section-desc">Recompresión JPEG al 90% por defecto con visualización amplificada de diferencias para identificar ediciones o pegados localizados.</p>',
                unsafe_allow_html=True,
            )

            ctl1, ctl2 = st.columns(2)
            with ctl1:
                ela_quality = st.slider("Calidad de recompresión JPEG (%)", min_value=70, max_value=98, value=90, step=1)
            with ctl2:
                auto_scale = st.checkbox("Amplificación automática", value=True)
                manual_scale = None if auto_scale else float(st.slider("Factor de amplificación", 5, 45, 20))

            ela_res = compute_ela(active_bytes, jpeg_quality=ela_quality, amplification=manual_scale)
            st.session_state["last_ela_result"] = ela_res
            st.session_state["last_ela_for_hash"] = exif_result.sha256

            em1, em2, em3, em4 = st.columns(4)
            em1.metric("Error medio", f"{ela_res.mean_error:.3f}")
            em2.metric("Error máximo", f"{ela_res.max_error} / 255")
            em3.metric("Desviación estándar", f"{ela_res.std_error:.3f}")
            em4.metric("Píxeles sobre umbral", f"{ela_res.high_error_pct:.2f}%", f"Escala x{ela_res.scale_factor}")

            ev1, ev2 = st.columns(2)
            ev1.image(active_bytes, caption="Original", width="stretch")
            ev2.image(
                ela_res.ela_png_bytes,
                caption=f"Mapa ELA (JPEG {ela_res.jpeg_quality}%, escala x{ela_res.scale_factor})",
                width="stretch",
            )
            st.caption(f"Interpretación: {ela_res.interpretation}")
            st.download_button(
                label="Descargar mapa ELA (.png)",
                data=ela_res.ela_png_bytes,
                file_name=f"{Path(active_name).stem}_ela_q{ela_res.jpeg_quality}.png",
                mime="image/png",
            )

            st.divider()

            st.markdown('<p class="section-title">Planos de bits (Bit-Plane Slicing)</p>', unsafe_allow_html=True)
            st.markdown(
                '<p class="section-desc">Separación del bit seleccionado (Bit 0 = LSB por defecto) en los canales R, G y B para inspección visual de patrones esteganográficos.</p>',
                unsafe_allow_html=True,
            )

            bit_idx = st.selectbox(
                "Plano de bit",
                options=[0, 1, 2, 3, 4, 5, 6, 7],
                index=0,
                format_func=lambda b: f"Bit {b} ({'LSB — Menos significativo' if b == 0 else 'MSB — Más significativo' if b == 7 else 'Intermedio'})",
            )

            bp_res = extract_rgb_bit_planes(active_bytes, bit_index=bit_idx)

            bp_r, bp_g, bp_b = st.columns(3)
            with bp_r:
                st.image(bp_res.red_png_bytes, caption=f"Canal R (Bit {bit_idx})", width="stretch")
                st.caption(
                    f"Bits=1: {bp_res.ones_ratio_rgb[0]*100:.2f}% | Transiciones: {bp_res.transition_rate_rgb[0]*100:.2f}%"
                )
            with bp_g:
                st.image(bp_res.green_png_bytes, caption=f"Canal G (Bit {bit_idx})", width="stretch")
                st.caption(
                    f"Bits=1: {bp_res.ones_ratio_rgb[1]*100:.2f}% | Transiciones: {bp_res.transition_rate_rgb[1]*100:.2f}%"
                )
            with bp_b:
                st.image(bp_res.blue_png_bytes, caption=f"Canal B (Bit {bit_idx})", width="stretch")
                st.caption(
                    f"Bits=1: {bp_res.ones_ratio_rgb[2]*100:.2f}% | Transiciones: {bp_res.transition_rate_rgb[2]*100:.2f}%"
                )

            with st.expander(f"Ver plano RGB combinado (Bit {bit_idx})", expanded=False):
                st.image(bp_res.combined_rgb_png_bytes, caption=f"Plano RGB combinado (Bit {bit_idx})", width="stretch")

    # --- Sub-pestaña 3: Laboratorio Demo ---
    with sub_lab:
        st.markdown('<p class="section-title">Laboratorio de inserción LSB</p>', unsafe_allow_html=True)
        st.markdown(
            '<p class="section-desc">Oculta un mensaje de texto UTF-8 en los bits menos significativos de una imagen portadora y descárgala en formato PNG sin pérdida para demostraciones.</p>',
            unsafe_allow_html=True,
        )

        source_options = ["Usar imagen actualmente cargada"] if active_bytes is not None else []
        source_options.extend(["Subir imagen portadora", "Generar lienzo limpio"])

        chosen_source = st.radio("Imagen portadora", options=source_options, horizontal=True)

        cover_bytes: bytes | None = None
        cover_name = "lienzo_demo.png"

        if chosen_source == "Usar imagen actualmente cargada" and active_bytes is not None:
            cover_bytes = active_bytes
            cover_name = active_name
        elif chosen_source == "Subir imagen portadora":
            lab_upload = st.file_uploader(
                "Subir imagen portadora",
                type=["jpg", "jpeg", "png"],
                key="lab_cover_uploader",
            )
            if lab_upload is not None:
                cover_bytes = lab_upload.getvalue()
                cover_name = lab_upload.name
        else:
            cover_bytes = create_clean_demo_canvas()
            cover_name = "lienzo_demo.png"

        if cover_bytes is not None:
            with Image.open(io.BytesIO(cover_bytes)) as cov_img:
                cov_w, cov_h = cov_img.size
            max_cap = calculate_lsb_capacity(cov_w, cov_h)

            col_prev, col_form = st.columns([1, 1.35], gap="large")
            with col_prev:
                st.image(cover_bytes, caption=f"{cover_name} ({cov_w} x {cov_h} px)", width="stretch")
                st.caption(f"Capacidad disponible: {max_cap:,} bytes ({format_bytes(max_cap)})")

            with col_form:
                secret_text = st.text_area(
                    "Mensaje secreto (UTF-8)",
                    value="OPERACION IMGX-RAY: Mensaje confidencial oculto mediante esteganografia LSB.",
                    height=135,
                    help="Se empaqueta con cabecera IXR1 y verificación de integridad CRC32.",
                )
                msg_bytes_len = len(secret_text.encode("utf-8"))
                st.caption(f"Longitud: {msg_bytes_len:,} / {max_cap:,} bytes")

                if st.button("Ocultar mensaje mediante LSB", type="primary", width="stretch"):
                    if not secret_text.strip():
                        st.error("Introduce un mensaje antes de generar la estego-imagen.")
                    elif msg_bytes_len > max_cap:
                        st.error("El mensaje excede la capacidad de la imagen portadora.")
                    else:
                        embed_res = embed_lsb_message(cover_bytes, secret_text)
                        st.session_state["lab_stego_result"] = embed_res
                        st.session_state["lab_stego_filename"] = f"{Path(cover_name).stem}_lsb_secreto.png"

            if "lab_stego_result" in st.session_state:
                lab_res = st.session_state["lab_stego_result"]
                st.markdown(
                    f'<div class="status-row">{badge_html("Limpio", "Generado")} <span style="margin-left:0.5rem;font-size:0.84rem;color:#9CA3AF;">Mensaje incrustado en formato PNG sin pérdida. Sube el archivo resultante para verificar su detección.</span></div>',
                    unsafe_allow_html=True,
                )

                lm1, lm2, lm3 = st.columns(3)
                lm1.metric("Payload ocultado", f"{lab_res.payload_bytes_len} B")
                lm2.metric("Bits modificados", f"{lab_res.bits_modified:,} / {lab_res.total_bits_embedded:,}")
                psnr_label = "Infinito" if lab_res.psnr_db == float("inf") else f"{lab_res.psnr_db:.2f} dB"
                lm3.metric("Fidelidad (PSNR)", psnr_label)

                st.download_button(
                    label="Descargar estego-imagen (.png)",
                    data=lab_res.stego_png_bytes,
                    file_name=st.session_state["lab_stego_filename"],
                    mime="image/png",
                    type="primary",
                )


# ===========================================================================
# PESTAÑA 4: SANITIZACIÓN, CADENA DE CUSTODIA Y REPORTE FORENSE
# ===========================================================================
with tab_sanitizer:
    if active_bytes is None or exif_result is None or eof_result is None or lsb_result is None or threat_result is None:
        st.info("Carga una imagen en la barra lateral para sanitizar metadatos, revisar la cadena de custodia y exportar el reporte forense.")
    else:
        if st.session_state.get("sanitized_for_hash") != exif_result.sha256:
            st.session_state.pop("sanitized_result", None)

        st.markdown('<p class="section-title">Sanitizador de privacidad (DLP)</p>', unsafe_allow_html=True)
        st.markdown(
            '<p class="section-desc">Reconstruye la imagen a partir de los píxeles puros (preservando orientación) para eliminar EXIF, GPS, XMP, chunks textuales y bytes anexados post-EOF.</p>',
            unsafe_allow_html=True,
        )

        if st.button("Sanitizar imagen", type="primary"):
            with st.spinner("Sanitizando archivo y recalculando hashes..."):
                san_res = sanitize_image(active_bytes, active_name)
                st.session_state["sanitized_result"] = san_res
                st.session_state["sanitized_for_hash"] = exif_result.sha256

        san_result: SanitizationResult | None = st.session_state.get("sanitized_result")
        if san_result is not None:
            st.markdown(
                f'<div class="status-row">{badge_html("Limpio", "Sanitización verificada")} <span style="margin-left:0.5rem;font-size:0.84rem;color:#9CA3AF;">Riesgo DLP reducido de {html.escape(san_result.before_exif.risk_level)} a {html.escape(san_result.after_exif.risk_level)}.</span></div>',
                unsafe_allow_html=True,
            )

            s1, s2, s3, s4 = st.columns(4)
            s1.metric(
                "Tamaño final",
                format_bytes(san_result.after_exif.file_size_bytes),
                delta=f"{-san_result.size_diff_bytes:+,} B ({-san_result.size_diff_percent:+.1f}%)",
                delta_color="inverse",
            )
            s2.metric(
                "Metadatos EXIF",
                f"{san_result.after_exif.exif_tag_count}",
                delta=f"{san_result.after_exif.exif_tag_count - san_result.before_exif.exif_tag_count}",
                delta_color="inverse",
            )
            s3.metric(
                "GPS",
                "Eliminado" if san_result.after_exif.gps is None else "Presente",
                delta="Antes: Sí" if san_result.before_exif.gps else "Antes: No",
                delta_color="off",
            )
            s4.metric(
                "Post-EOF",
                f"{san_result.after_trailing.trailing_size:,} B",
                delta=f"Antes: {san_result.before_trailing.trailing_size:,} B",
                delta_color="off",
            )

            comp_rows = [
                {
                    "Indicador": "Tamaño",
                    "Antes": f"{format_bytes(san_result.before_exif.file_size_bytes)} ({san_result.before_exif.file_size_bytes:,} B)",
                    "Después": f"{format_bytes(san_result.after_exif.file_size_bytes)} ({san_result.after_exif.file_size_bytes:,} B)",
                },
                {
                    "Indicador": "Etiquetas de metadatos",
                    "Antes": str(san_result.before_exif.exif_tag_count),
                    "Después": str(san_result.after_exif.exif_tag_count),
                },
                {
                    "Indicador": "Modelo de dispositivo",
                    "Antes": san_result.before_exif.device_display,
                    "Después": san_result.after_exif.device_display,
                },
                {
                    "Indicador": "Coordenadas GPS",
                    "Antes": (
                        f"{san_result.before_exif.gps.latitude:.6f}, {san_result.before_exif.gps.longitude:.6f}"
                        if san_result.before_exif.gps
                        else "No presentes"
                    ),
                    "Después": "Eliminadas",
                },
                {
                    "Indicador": "Bytes post-EOF",
                    "Antes": f"{san_result.before_trailing.trailing_size:,} B",
                    "Después": f"{san_result.after_trailing.trailing_size:,} B",
                },
                {
                    "Indicador": "Riesgo DLP",
                    "Antes": f"{san_result.before_exif.risk_level} ({san_result.before_exif.risk_score}/100)",
                    "Después": f"{san_result.after_exif.risk_level} ({san_result.after_exif.risk_score}/100)",
                },
            ]
            st.dataframe(pd.DataFrame(comp_rows), width="stretch", hide_index=True)

            st.download_button(
                label=f"Descargar imagen sanitizada ({san_result.output_filename})",
                data=san_result.clean_bytes,
                file_name=san_result.output_filename,
                mime=san_result.mime_type,
                type="primary",
            )

        st.divider()

        st.markdown('<p class="section-title">Cadena de custodia (MD5 y SHA-256)</p>', unsafe_allow_html=True)
        custody_rows = [
            {
                "Estado": "Original",
                "Archivo": active_name,
                "Tamaño": format_bytes(exif_result.file_size_bytes),
                "MD5": exif_result.md5,
                "SHA-256": exif_result.sha256,
            }
        ]
        if san_result is not None:
            custody_rows.append(
                {
                    "Estado": "Sanitizada",
                    "Archivo": san_result.output_filename,
                    "Tamaño": format_bytes(san_result.after_exif.file_size_bytes),
                    "MD5": san_result.after_exif.md5,
                    "SHA-256": san_result.after_exif.sha256,
                }
            )
        else:
            custody_rows.append(
                {
                    "Estado": "Sanitizada",
                    "Archivo": "Pendiente de sanitización",
                    "Tamaño": "-",
                    "MD5": "-",
                    "SHA-256": "-",
                }
            )
        st.dataframe(pd.DataFrame(custody_rows), width="stretch", hide_index=True)

        st.divider()

        st.markdown('<p class="section-title">Exportación de reporte forense</p>', unsafe_allow_html=True)
        st.markdown(
            '<p class="section-desc">Genera un documento estructurado con hashes de cadena de custodia, hallazgos de Threat Hunting, metadatos EXIF/GPS, post-EOF, LSB y resultado de sanitización.</p>',
            unsafe_allow_html=True,
        )

        ela_for_report = (
            st.session_state.get("last_ela_result")
            if st.session_state.get("last_ela_for_hash") == exif_result.sha256
            else None
        )

        report_html = build_forensic_report_html(
            filename=active_name,
            exif=exif_result,
            eof=eof_result,
            lsb=lsb_result,
            threat=threat_result,
            ela=ela_for_report,
            sanitized=san_result,
        )
        report_json = build_forensic_report_json(
            filename=active_name,
            exif=exif_result,
            eof=eof_result,
            lsb=lsb_result,
            threat=threat_result,
            ela=ela_for_report,
            sanitized=san_result,
        )

        stem = Path(active_name).stem or "evidencia"
        rc1, rc2 = st.columns(2)
        with rc1:
            st.download_button(
                label="Exportar reporte HTML (imprimir a PDF)",
                data=report_html.encode("utf-8"),
                file_name=f"reporte_forense_{stem}.html",
                mime="text/html",
                type="primary",
                width="stretch",
            )
        with rc2:
            st.download_button(
                label="Exportar reporte JSON",
                data=report_json.encode("utf-8"),
                file_name=f"reporte_forense_{stem}.json",
                mime="application/json",
                width="stretch",
            )


# ===========================================================================
# PESTAÑA 5: AUDITORÍA POR LOTES (BATCH MODE)
# ===========================================================================
with tab_batch:
    st.markdown('<p class="section-title">Auditoría y sanitización por lotes</p>', unsafe_allow_html=True)
    st.markdown(
        '<p class="section-desc">Procesa múltiples imágenes de forma simultánea para evaluar GPS, IOCs, políglotas, entropía y Magic Bytes, y descarga un paquete ZIP con todas las versiones limpias y reportes consolidados.</p>',
        unsafe_allow_html=True,
    )

    batch_uploads = st.file_uploader(
        "Seleccionar múltiples imágenes",
        type=["jpg", "jpeg", "png"],
        accept_multiple_files=True,
        key="batch_uploader",
    )

    bc1, bc2 = st.columns([1.2, 1])
    with bc1:
        run_uploaded_batch = st.button(
            f"Auditar y sanitizar lote ({len(batch_uploads)} archivo(s))",
            type="primary",
            disabled=len(batch_uploads) == 0,
            width="stretch",
        )
    with bc2:
        run_demo_batch = st.button(
            "Ejecutar Lote Demo (3 muestras)",
            width="stretch",
        )

    if run_uploaded_batch and batch_uploads:
        payload_list = [(f.name, f.getvalue()) for f in batch_uploads]
        with st.spinner(f"Procesando {len(payload_list)} archivo(s)..."):
            st.session_state["batch_result"] = process_image_batch(payload_list)

    if run_demo_batch:
        sample_files = [
            SAMPLES_DIR / "foto_la_paz_exif_gps.jpg",
            SAMPLES_DIR / "evidencia_lsb_secreto.png",
            SAMPLES_DIR / "poliglota_threat_hunting.jpg",
        ]
        if not all(p.exists() for p in sample_files):
            generate_all_samples()
        payload_list = [(p.name, p.read_bytes()) for p in sample_files]
        with st.spinner("Procesando muestras de demostración..."):
            st.session_state["batch_result"] = process_image_batch(payload_list)

    batch_res: BatchProcessResult | None = st.session_state.get("batch_result")
    if batch_res is not None:
        st.divider()
        ok_items = [i for i in batch_res.items if i.status == "OK"]
        bk1, bk2, bk3, bk4, bk5 = st.columns(5)
        bk1.metric("Procesados", f"{len(ok_items)} / {len(batch_res.items)}")
        bk2.metric("Con GPS", f"{sum(1 for i in ok_items if i.has_gps)}")
        bk3.metric("Con IOCs / Políglotas", f"{sum(1 for i in ok_items if (i.ioc_count + i.polyglot_count) > 0)}")
        bk4.metric("Magic suplantado", f"{sum(1 for i in ok_items if not i.magic_ok)}")
        bk5.metric("Con LSB oculto", f"{sum(1 for i in ok_items if i.lsb_found)}")

        st.markdown('<p class="section-title">Resumen de riesgo del lote</p>', unsafe_allow_html=True)
        display_cols = [
            "Archivo",
            "Riesgo Global",
            "Puntaje",
            "Magic Bytes",
            "GPS",
            "IOCs",
            "Políglotas",
            "Post-EOF (B)",
            "Entropía",
            "LSB Oculto",
            "Rastros IA/Edición",
        ]
        batch_df = pd.DataFrame(batch_res.summary_rows)
        st.dataframe(batch_df[display_cols], width="stretch", hide_index=True)

        with st.expander("Tabla completa con cadena de custodia (MD5 y SHA-256)", expanded=False):
            st.dataframe(batch_df, width="stretch", hide_index=True)

        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        dl1, dl2, dl3 = st.columns([1.6, 1, 1])
        with dl1:
            st.download_button(
                label="Descargar paquete ZIP (imágenes limpias + JSON + CSV)",
                data=batch_res.zip_bytes,
                file_name=f"imgx_ray_lote_sanitizado_{ts}.zip",
                mime="application/zip",
                type="primary",
                width="stretch",
            )
        with dl2:
            st.download_button(
                label="Descargar reporte JSON",
                data=batch_res.json_report_str.encode("utf-8"),
                file_name=f"reporte_lote_{ts}.json",
                mime="application/json",
                width="stretch",
            )
        with dl3:
            st.download_button(
                label="Descargar reporte CSV",
                data=batch_res.csv_report_str.encode("utf-8-sig"),
                file_name=f"reporte_lote_{ts}.csv",
                mime="text/csv",
                width="stretch",
            )
