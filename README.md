# 🛡️ ImgX-Ray: Suite DFIR & DLP para Auditoría Forense de Imágenes

Aplicación web profesional de **Forense Digital (DFIR)** y **Prevención de Fuga de Datos (DLP)** construida con **Python** y **Streamlit**. Permite auditar metadatos EXIF/GPS, realizar Threat Hunting binario (Magic Bytes, entropía de Shannon, IOCs/políglotas y metadatos profundos XMP/PNG), ejecutar esteganálisis avanzado (ELA, planos de bits R/G/B y LSB), mantener cadena de custodia (MD5/SHA-256), exportar reportes forenses (HTML/JSON) y sanitizar imágenes de forma individual o por lotes.

---

## ✨ Módulos de la Suite

### 📍 1. Metadatos y GPS (EXIF · DLP)
- Extrae y muestra en tabla el **modelo de dispositivo**, **fecha**, **software/firmware**, **dimensiones**, formato, autor y hashes **MD5 / SHA-256**.
- Convierte coordenadas **GPS (DMS → Decimales)** y las representa en un **mapa interactivo** (`st.map()`).
- Calcula un **Nivel de Riesgo de Privacidad** (`Bajo` / `Medio` / `Alto`) con puntaje `0–100` y factores detectados.

### 🕵️ 2. Threat Hunting y Análisis Binario (DFIR)
- **Verificación de Magic Bytes:** Compara la firma hexadecimal real de los primeros bytes con la extensión declarada para detectar archivos renombrados o suplantados.
- **Cálculo de Entropía de Shannon (`0.0` a `8.0`):** Evalúa entropía global, por zonas (cabecera, cuerpo y post-EOF) y perfil por bloques, alertando cuando supera umbrales sospechosos (`> 7.5`) en zonas anómalas.
- **Escáner de IOCs y Políglotas:** Detecta firmas de archivos incrustados (`PK\x03\x04` ZIP/DOCX/APK, `%PDF-`, RAR, 7z, PE/EXE verificado, ELF, imágenes concatenadas) y cadenas sospechosas (URLs, IPs, `<?php`, `<script>`, `powershell`, `cmd.exe`, `/bin/sh`, `eval(`).
- **Metadatos Profundos (PNG `tEXt`/`iTXt`/`zTXt` y XMP):** Extrae bloques textuales y paquetes XMP para identificar software de edición (Photoshop, GIMP, Lightroom, etc.) o rastros de generación por IA (Stable Diffusion, ComfyUI, Firefly, C2PA, IPTC `trainedAlgorithmicMedia`).

### 🔬 3. Forense, Esteganálisis Avanzado y Laboratorio Demo
- **Detector Post-EOF (`EOI` en JPEG / `IEND` en PNG):** Analiza segmentos y chunks hasta el marcador exacto de fin de archivo, muestra vista ASCII y volcado hexadecimal (hexdump) y permite descargar los bytes anexados.
- **Detector y Extractor LSB:** Extrae mensajes UTF-8 ocultos mediante `IXR1 + CRC32` o patrones LSB genéricos.
- **ELA (Error Level Analysis):** Recompresión JPEG al 90% (ajustable) con amplificación visual de diferencias y métricas estadísticas para detectar manipulación o pegado (*splicing*).
- **Bit-Plane Slicing (Planos de Bits):** Visualización independiente del plano de bits (LSB por defecto, seleccionable de Bit 0 a Bit 7) para los canales **R**, **G** y **B** por separado, con tasas de bits `1` y transiciones horizontales.
- **Laboratorio Demo:** Permite ocultar mensajes secretos en una imagen vía LSB y descargar el `.png` para pruebas en vivo.

### 🧹 4. Sanitizador, Cadena de Custodia y Reporte Forense
- Elimina EXIF, GPS, XMP, chunks textuales y payloads post-EOF reconstruyendo la imagen desde sus píxeles puros, con comparativa verificada antes/después.
- **Cadena de Custodia:** Calcula y compara los hashes **MD5** y **SHA-256** de la imagen original y la versión sanitizada.
- **Exportación de Reportes:** Genera un **Reporte Forense HTML** limpio listo para imprimir a PDF (`Ctrl+P`) y un **Reporte JSON** estructurado.

### 📦 5. Procesamiento por Lotes (Batch Mode)
- Permite subir múltiples imágenes simultáneamente (o ejecutar el lote demo con las 3 muestras locales).
- Genera una tabla resumen de riesgo (Riesgo Global, Magic Bytes, GPS, IOCs, Políglotas, Entropía, LSB y rastros IA/Edición).
- Permite descargar un único archivo `.zip` que incluye todas las **imágenes sanitizadas** y el reporte consolidado en **JSON** y **CSV**.

---

## 📁 Estructura del Proyecto

```text
.
├── .streamlit/
│   └── config.toml                    # Tema oscuro DFIR para Streamlit
├── core/
│   ├── __init__.py
│   ├── exif_analyzer.py               # EXIF, GPS, MD5/SHA-256 y riesgo DLP
│   ├── forensics.py                   # Detector post-EOF (EOI / IEND) y hexdump
│   ├── steganography.py               # Esteganografía LSB (embed/extract)
│   ├── threat_hunting.py              # Magic Bytes, Entropía Shannon, IOCs, Políglotas, XMP/PNG
│   ├── steganalysis.py                # ELA (90%) y Bit-Plane Slicing R/G/B
│   ├── sanitizer.py                   # Sanitizador de privacidad antes/después
│   ├── reporting.py                   # Cadena de Custodia y reportes HTML/JSON
│   └── batch_processor.py             # Procesamiento por lotes y empaquetado ZIP
├── samples/                           # Generado automáticamente por generar_pruebas.py
│   ├── foto_la_paz_exif_gps.jpg       # Muestra 1: EXIF + GPS (La Paz, Bolivia)
│   ├── evidencia_lsb_secreto.png      # Muestra 2: Mensaje secreto oculto por LSB
│   └── poliglota_threat_hunting.jpg   # Muestra 3: Políglota JPG+ZIP + XMP + IOCs inofensivos
├── tests/
│   ├── test_core.py                   # Pruebas unitarias completas DFIR & DLP
│   └── test_app_smoke.py              # Smoke test interactivo de la app Streamlit
├── app.py                             # Aplicación web principal (Streamlit)
├── generar_pruebas.py                 # Generador de las 3 muestras de prueba
├── requirements.txt                   # Dependencias ligeras (Pillow, numpy, pandas, piexif, streamlit)
├── Dockerfile                         # Contenedor ligero listo en puerto 8501
└── .dockerignore
```

---

## 🚀 Ejecución Local

### 1. Entorno virtual e instalación
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Generar las 3 muestras de prueba
```bash
python generar_pruebas.py
```

### 3. Ejecutar pruebas automatizadas
```bash
python -m unittest discover -s tests -v
```

### 4. Levantar la aplicación
```bash
streamlit run app.py
```
Abre `http://localhost:8501`.

---

## 🐳 Ejecución con Docker

```bash
docker build -t imgx-ray:latest .
docker run --rm -p 8501:8501 --name imgx-ray imgx-ray:latest
```

Abre [http://localhost:8501](http://localhost:8501). Las 3 imágenes de muestra en `samples/` vienen pregeneradas dentro del contenedor.
