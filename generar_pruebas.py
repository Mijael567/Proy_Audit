"""Script generador de imágenes de prueba para ImgX-Ray DFIR & DLP.

Crea automáticamente 3 imágenes en la carpeta `samples/`:
1. `foto_la_paz_exif_gps.jpg`: Imagen JPEG con metadatos EXIF completos y coordenadas GPS
   ficticias ubicadas en La Paz, Bolivia (-16.495545, -68.133622).
2. `evidencia_lsb_secreto.png`: Imagen PNG con un mensaje secreto oculto mediante
   esteganografía LSB (Least Significant Bit).
3. `poliglota_threat_hunting.jpg`: Imagen JPEG políglota inofensiva con paquete XMP
   (trazas de edición/IA) y un archivo ZIP anexado tras EOI con cadenas IOC simuladas
   y datos de alta entropía para demostrar el módulo de Threat Hunting en vivo.
"""

from __future__ import annotations

import io
import random
import struct
import zipfile
from pathlib import Path

import piexif
from PIL import Image, ImageDraw, ImageFont

from core.steganography import embed_lsb_message


SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

# Coordenadas ficticias en La Paz, Bolivia (zona Plaza Murillo / centro histórico)
LA_PAZ_LAT = -16.495545
LA_PAZ_LON = -68.133622
LA_PAZ_ALT_M = 3640.0

SECRET_LSB_MESSAGE = (
    "CONFIDENCIAL [ImgX-Ray]: Evidencia digital #LPZ-2026 verificada. "
    "Clave de auditoria forense: ILLIMANI-3640-SEC. "
    "Este mensaje fue ocultado en el plano LSB de los canales RGB."
)

POLYGLOT_IOC_DEMO_TEXT = (
    "=== IMGX-RAY DFIR DEMO (INOFENSIVO) ===\n"
    "Simulacion educativa de archivo poliglota JPEG+ZIP para Threat Hunting.\n"
    "URL simulada (RFC 2606): http://c2-simulado.example.invalid/beacon\n"
    "IP simulada (RFC 5737 TEST-NET-2): 198.51.100.42\n"
    "Patron PHP simulado: <?php // DEMO INOFENSIVA IMGX-RAY ?>\n"
    "Patron HTML simulado: <script>/* DEMO INOFENSIVA */</script>\n"
    "Patron comando simulado: powershell -NoProfile -Command \"Write-Host Demo\"\n"
)


def _decimal_to_dms_rational(decimal_deg: float) -> tuple[tuple[int, int], tuple[int, int], tuple[int, int]]:
    """Convierte grados decimales positivos/negativos a tuplas racionales EXIF (D, M, S)."""
    abs_val = abs(decimal_deg)
    degrees = int(abs_val)
    minutes_float = (abs_val - degrees) * 60.0
    minutes = int(minutes_float)
    seconds_float = (minutes_float - minutes) * 60.0
    seconds_num = int(round(seconds_float * 100))
    return ((degrees, 1), (minutes, 1), (seconds_num, 100))


def _load_font(size: int) -> ImageFont.ImageFont:
    """Intenta cargar una fuente TrueType común o recurre a la fuente por defecto de Pillow."""
    candidates = [
        "DejaVuSans-Bold.ttf",
        "arial.ttf",
        "C:/Windows/Fonts/segoeui.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ]
    for candidate in candidates:
        try:
            return ImageFont.truetype(candidate, size=size)
        except Exception:
            continue
    return ImageFont.load_default()


def _create_la_paz_canvas(width: int = 960, height: int = 600) -> Image.Image:
    """Dibuja una postal estilizada de La Paz y el nevado Illimani para la muestra EXIF/GPS."""
    img = Image.new("RGB", (width, height), (12, 18, 34))
    draw = ImageDraw.Draw(img)

    # Gradiente nocturno / crepuscular andino
    for y in range(height):
        t = y / max(height - 1, 1)
        r = int(12 + 26 * (1 - abs(t - 0.45) * 1.4))
        g = int(20 + 48 * (1 - t) * 0.7)
        b = int(42 + 88 * (1 - t * 0.7))
        draw.line([(0, y), (width, y)], fill=(max(8, r), max(12, g), max(24, b)))

    # Estrellas sutiles
    stars = [(90, 65), (185, 42), (310, 88), (470, 50), (610, 74), (745, 38), (855, 92), (910, 55)]
    for sx, sy in stars:
        draw.ellipse((sx - 2, sy - 2, sx + 2, sy + 2), fill=(210, 235, 255))

    # Silueta del nevado Illimani
    mountain_body = [
        (0, 440), (140, 345), (275, 380), (430, 245),
        (515, 215), (585, 250), (660, 228), (790, 330),
        (960, 375), (960, 600), (0, 600),
    ]
    draw.polygon(mountain_body, fill=(24, 36, 62))

    # Cumbres nevadas
    snow_cap_1 = [(430, 245), (515, 215), (585, 250), (545, 282), (490, 268), (455, 288)]
    snow_cap_2 = [(605, 252), (660, 228), (710, 268), (670, 284), (632, 270)]
    draw.polygon(snow_cap_1, fill=(224, 240, 255))
    draw.polygon(snow_cap_2, fill=(208, 230, 252))

    # Horizonte urbano estilizado de La Paz
    buildings = [
        (40, 430, 95, 560), (110, 405, 165, 560), (185, 445, 245, 560),
        (260, 390, 325, 560), (345, 420, 415, 560), (440, 450, 520, 560),
        (540, 400, 605, 560), (625, 430, 695, 560), (715, 385, 785, 560),
        (805, 425, 895, 560),
    ]
    for x1, y1, x2, y2 in buildings:
        draw.rectangle((x1, y1, x2, y2), fill=(15, 22, 38), outline=(36, 56, 88), width=2)
        for wy in range(y1 + 14, y2 - 14, 18):
            for wx in range(x1 + 10, x2 - 12, 16):
                if (wx + wy) % 3 != 0:
                    draw.rectangle((wx, wy, wx + 7, wy + 8), fill=(0, 229, 255))

    # Línea de teleférico decorativa
    draw.line([(0, 365), (960, 325)], fill=(0, 229, 255), width=2)
    draw.rounded_rectangle((465, 342, 510, 372), radius=6, fill=(255, 77, 109), outline=(255, 255, 255), width=2)

    # Panel informativo estilo OSINT
    draw.rounded_rectangle((36, 32, 535, 152), radius=12, fill=(9, 13, 22), outline=(0, 229, 255), width=2)
    title_font = _load_font(24)
    body_font = _load_font(15)
    draw.text((56, 48), "IMGX-RAY // MUESTRA EXIF + GPS", fill=(0, 229, 255), font=title_font)
    draw.text((56, 86), "Ubicacion simulada: La Paz, Bolivia (3,640 m s.n.m.)", fill=(230, 237, 243), font=body_font)
    draw.text((56, 114), "Dispositivo simulado: Samsung Galaxy S24 Ultra", fill=(148, 163, 184), font=body_font)

    return img


def generate_exif_gps_sample(output_path: Path) -> Path:
    """Genera una imagen JPEG con metadatos EXIF y coordenadas GPS de La Paz, Bolivia."""
    img = _create_la_paz_canvas()

    lat_ref = b"S" if LA_PAZ_LAT < 0 else b"N"
    lon_ref = b"W" if LA_PAZ_LON < 0 else b"E"

    exif_dict = {
        "0th": {
            piexif.ImageIFD.Make: b"Samsung",
            piexif.ImageIFD.Model: b"Galaxy S24 Ultra",
            piexif.ImageIFD.Software: b"Android 14 / One UI 6.1 (ImgX-Ray Demo)",
            piexif.ImageIFD.DateTime: b"2026:11:20 15:42:18",
            piexif.ImageIFD.Artist: b"Analista Forense Demo",
            piexif.ImageIFD.Copyright: b"ImgX-Ray Laboratorio Forense",
            piexif.ImageIFD.Orientation: 1,
        },
        "Exif": {
            piexif.ExifIFD.DateTimeOriginal: b"2026:11:20 15:42:18",
            piexif.ExifIFD.DateTimeDigitized: b"2026:11:20 15:42:18",
            piexif.ExifIFD.LensModel: b"Samsung Wide 23mm f/1.7",
            piexif.ExifIFD.BodySerialNumber: b"SM-S928B-DEMO-0042",
            piexif.ExifIFD.ISOSpeedRatings: 100,
        },
        "GPS": {
            piexif.GPSIFD.GPSVersionID: (2, 3, 0, 0),
            piexif.GPSIFD.GPSLatitudeRef: lat_ref,
            piexif.GPSIFD.GPSLatitude: _decimal_to_dms_rational(LA_PAZ_LAT),
            piexif.GPSIFD.GPSLongitudeRef: lon_ref,
            piexif.GPSIFD.GPSLongitude: _decimal_to_dms_rational(LA_PAZ_LON),
            piexif.GPSIFD.GPSAltitudeRef: 0,
            piexif.GPSIFD.GPSAltitude: (int(LA_PAZ_ALT_M * 10), 10),
        },
        "1st": {},
        "thumbnail": None,
    }

    exif_bytes = piexif.dump(exif_dict)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(output_path, format="JPEG", quality=92, exif=exif_bytes)
    return output_path


def _create_lsb_cover_canvas(width: int = 860, height: int = 520) -> Image.Image:
    """Crea una imagen PNG con estética ciberseguridad para ocultar un mensaje secreto por LSB."""
    img = Image.new("RGB", (width, height), (9, 13, 22))
    draw = ImageDraw.Draw(img)

    for x in range(0, width, 40):
        draw.line([(x, 0), (x, height)], fill=(19, 30, 48), width=1)
    for y in range(0, height, 40):
        draw.line([(0, y), (width, y)], fill=(19, 30, 48), width=1)

    cx, cy = width // 2, height // 2 + 15
    for radius, color in [(210, (16, 48, 72)), (155, (0, 128, 160)), (100, (0, 229, 255)), (48, (0, 255, 163))]:
        draw.ellipse((cx - radius, cy - radius, cx + radius, cy + radius), outline=color, width=2)

    draw.line([(cx - 230, cy), (cx + 230, cy)], fill=(0, 160, 190), width=1)
    draw.line([(cx, cy - 230), (cx, cy + 230)], fill=(0, 160, 190), width=1)

    draw.rounded_rectangle((40, 28, width - 40, 120), radius=12, fill=(14, 22, 38), outline=(0, 255, 163), width=2)
    title_font = _load_font(24)
    body_font = _load_font(15)
    draw.text((64, 44), "IMGX-RAY // EVIDENCIA CON ESTEGANOGRAFIA LSB", fill=(0, 255, 163), font=title_font)
    draw.text(
        (64, 82),
        "Imagen aparentemente limpia. Inspecciona el plano LSB en el Modulo 2 para extraer el secreto.",
        fill=(220, 230, 240),
        font=body_font,
    )

    draw.rounded_rectangle((220, height - 68, width - 220, height - 26), radius=8, fill=(17, 24, 39), outline=(0, 229, 255), width=1)
    draw.text((258, height - 56), "LSB CHANNEL: RGB 1-BIT  |  FORMAT: PNG LOSSLESS", fill=(0, 229, 255), font=body_font)

    return img


def generate_lsb_secret_sample(output_path: Path) -> Path:
    """Genera una imagen PNG con un mensaje de texto secreto oculto mediante LSB."""
    cover_img = _create_lsb_cover_canvas()
    buf = io.BytesIO()
    cover_img.save(buf, format="PNG")

    embed_res = embed_lsb_message(buf.getvalue(), SECRET_LSB_MESSAGE)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(embed_res.stego_png_bytes)
    return output_path


def _create_polyglot_canvas(width: int = 880, height: int = 520) -> Image.Image:
    """Crea una imagen estilizada DFIR para la muestra políglota de Threat Hunting."""
    img = Image.new("RGB", (width, height), (14, 10, 20))
    draw = ImageDraw.Draw(img)

    # Cuadrícula técnica rojiza/cian
    for x in range(0, width, 44):
        draw.line([(x, 0), (x, height)], fill=(32, 18, 34), width=1)
    for y in range(0, height, 44):
        draw.line([(0, y), (width, y)], fill=(32, 18, 34), width=1)

    # Hexágono / escudo central DFIR
    cx, cy = width // 2, height // 2 + 25
    shield = [
        (cx, cy - 115),
        (cx + 100, cy - 60),
        (cx + 100, cy + 55),
        (cx, cy + 125),
        (cx - 100, cy + 55),
        (cx - 100, cy - 60),
    ]
    draw.polygon(shield, fill=(28, 16, 36), outline=(255, 59, 92), width=3)
    draw.line([(cx - 55, cy), (cx + 55, cy)], fill=(0, 229, 255), width=2)
    draw.line([(cx, cy - 55), (cx, cy + 55)], fill=(0, 229, 255), width=2)
    draw.ellipse((cx - 32, cy - 32, cx + 32, cy + 32), outline=(255, 184, 0), width=3)

    # Tarjeta superior
    draw.rounded_rectangle((36, 28, width - 36, 132), radius=12, fill=(18, 12, 26), outline=(255, 59, 92), width=2)
    title_font = _load_font(23)
    body_font = _load_font(15)
    draw.text((58, 44), "IMGX-RAY DFIR // MUESTRA POLIGLOTA (JPEG + ZIP + IOCs)", fill=(255, 92, 122), font=title_font)
    draw.text(
        (58, 82),
        "Contiene metadatos XMP (Photoshop/IA) y un archivo ZIP inofensivo anexado tras EOI (FF D9).",
        fill=(230, 237, 243),
        font=body_font,
    )

    draw.rounded_rectangle((170, height - 66, width - 170, height - 24), radius=8, fill=(24, 15, 32), outline=(255, 184, 0), width=1)
    draw.text((208, height - 54), "DFIR DEMO: PK\\x03\\x04 POLYGLOT  |  IOCs  |  ENTROPIA > 7.5", fill=(255, 184, 0), font=body_font)

    return img


def _inject_jpeg_xmp_segment(jpeg_bytes: bytes) -> bytes:
    """Inyecta un segmento APP1 XMP válido tras SOI (FF D8) con rastros simulados de edición e IA."""
    xmp_xml = (
        '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" '
        'xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
        'xmlns:iptcExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/" '
        'xmp:CreatorTool="Adobe Photoshop 2026 (ImgX-Ray DFIR Sample)" '
        'xmp:MetadataDate="2026-11-25T18:30:00Z" '
        'iptcExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia">'
        '<xmp:Description>Muestra educativa con XMP y traza simulada de Adobe Firefly</xmp:Description>'
        '</rdf:Description>'
        '</rdf:RDF>'
        '</x:xmpmeta>'
        '<?xpacket end="w"?>'
    ).encode("utf-8")

    payload = b"http://ns.adobe.com/xap/1.0/\x00" + xmp_xml
    app1_segment = b"\xFF\xE1" + struct.pack(">H", len(payload) + 2) + payload
    return jpeg_bytes[:2] + app1_segment + jpeg_bytes[2:]


def generate_polyglot_threat_sample(output_path: Path) -> Path:
    """Genera una imagen JPEG políglota inofensiva con XMP + archivo ZIP anexado tras EOI."""
    img = _create_polyglot_canvas()
    jpg_buf = io.BytesIO()
    img.save(jpg_buf, format="JPEG", quality=90)
    jpeg_with_xmp = _inject_jpeg_xmp_segment(jpg_buf.getvalue())

    # Construir un archivo ZIP inofensivo con cadenas IOC de demo + bloque de alta entropía
    rng = random.Random(20261126)
    high_entropy_blob = rng.randbytes(4096)

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w") as zf:
        zf.writestr("ioc_demo_inofensivo.txt", POLYGLOT_IOC_DEMO_TEXT.encode("utf-8"), compress_type=zipfile.ZIP_STORED)
        zf.writestr("bloque_entropia_demo.bin", high_entropy_blob, compress_type=zipfile.ZIP_STORED)

    polyglot_bytes = jpeg_with_xmp + zip_buf.getvalue()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(polyglot_bytes)
    return output_path


def generate_all_samples(target_dir: Path | None = None) -> tuple[Path, Path, Path]:
    """Genera las 3 imágenes de muestra y devuelve sus rutas."""
    out_dir = target_dir or SAMPLES_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    exif_path = generate_exif_gps_sample(out_dir / "foto_la_paz_exif_gps.jpg")
    lsb_path = generate_lsb_secret_sample(out_dir / "evidencia_lsb_secreto.png")
    polyglot_path = generate_polyglot_threat_sample(out_dir / "poliglota_threat_hunting.jpg")
    return exif_path, lsb_path, polyglot_path


if __name__ == "__main__":
    exif_file, lsb_file, polyglot_file = generate_all_samples()
    print("Imágenes de prueba generadas exitosamente:")
    print(f"  1. EXIF + GPS (La Paz, Bolivia)       : {exif_file} ({exif_file.stat().st_size:,} bytes)")
    print(f"  2. Esteganografía LSB secreta         : {lsb_file} ({lsb_file.stat().st_size:,} bytes)")
    print(f"  3. Políglota Threat Hunting (JPG+ZIP) : {polyglot_file} ({polyglot_file.stat().st_size:,} bytes)")
