"""Geração de QR codes para o registo TOTP (SVG, sem dependências de imagem)."""

from __future__ import annotations

import base64
import io

import qrcode
from qrcode.image.svg import SvgPathImage


def qr_svg_data_uri(data: str) -> str:
    """Devolve o QR code como data URI SVG, pronto a usar num <img src=...>."""
    img = qrcode.make(data, image_factory=SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"
