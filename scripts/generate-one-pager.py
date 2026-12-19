"""Render reference/Provian_One_Pager.md on one US Letter page.

Run with Python 3 and reportlab 4.4.9 after npm ci at the repository root.
Then run node provian-website/scripts/sync-docs.mjs to refresh the downloads.
"""
import hashlib
import io
import re
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "reference/Provian_One_Pager.md"
LOGO = ROOT / "provian-website/public/provian-logo.jpg"
FONTS = ROOT / "node_modules/@expo-google-fonts/inter"
WIDTH, HEIGHT = letter
MARGIN = 43.2
INK, BLUE = "#1B2233", "#2A6CC7"
NIGHT, ICE, GOLD = "#010206", "#E8ECF4", "#F0BD5C"


def typeset(text):
    text = re.sub(r"\*\*([^*]+)\*\*", r'<b><font color="#0C1020">\1</font></b>', escape(text))
    text = re.sub(r"\[([^\]]+)\]\((https://[^)]+)\)", r'<link href="\2" color="#246AD4">\1</link>', text)
    return text


def render():
    for name, weight in (("Inter", "400Regular"), ("Medium", "500Medium"),
                         ("Semibold", "600SemiBold"), ("Strong", "700Bold")):
        pdfmetrics.registerFont(TTFont(name, str(FONTS / weight / f"Inter_{weight}.ttf")))
    pdfmetrics.registerFontFamily("Inter", normal="Inter", bold="Strong")

    raw = SOURCE.read_bytes()
    lines = [s.strip() for s in raw.decode().splitlines() if s.strip()]
    title, tagline, date = lines[:3]
    month, publisher = date.split(" · ")
    pdf = io.BytesIO()
    page = Canvas(pdf, pagesize=letter, invariant=True, pageCompression=1,
                  initialFontName="Inter", lang="en-US")
    page.setTitle("Provian | " + tagline.strip("*"))
    page.setAuthor(publisher)
    page.setCreator("Provian")
    page.setSubject("One-page brief, " + month)
    page.setKeywords("source-sha256=" + hashlib.sha256(raw).hexdigest())
    page.setDateFormatter(lambda *_: datetime.strptime(month, "%B %Y").strftime("D:%Y%m"))

    def label(text, left, top, face, size, color, width=None):
        page.setFont(face, size)
        page.setFillColor(HexColor(color))
        advance = pdfmetrics.stringWidth(text, face, size)
        tracking = (width - advance) / (len(text) - 1) if width else 0
        page.drawString(left, HEIGHT - top, text, charSpace=tracking)

    page.setFillColor(HexColor(NIGHT))
    page.rect(0, HEIGHT - 93.75, WIDTH, 93.75, stroke=0, fill=1)
    page.rect(0, 0, WIDTH, 30, stroke=0, fill=1)
    page.drawImage(str(LOGO), 25.5, HEIGHT - 93.75, 93, 93.75)
    page.saveState()
    clip = page.beginPath()
    clip.rect(0, HEIGHT - 96, WIDTH, 2.25)
    page.clipPath(clip, stroke=0)
    page.linearGradient(0, 0, WIDTH, 0,
                        [HexColor("#4A9EFF"), HexColor("#6BB3FF"), HexColor("#E8A634")],
                        [0, .45, 1])
    page.restoreState()
    label(title.removeprefix("# ").upper(), 126, 45, "Strong", 30, ICE, 143)
    label(tagline.strip("*"), 126, 69.75, "Medium", 12, GOLD, 277.5)
    label(month.upper(), 490, 74.25, "Inter", 8.5, "#7C869C", WIDTH - MARGIN - 490)

    # Keep a fixed text size. Vary line spacing within the original margins.
    style = ParagraphStyle("Body", fontName="Inter", fontSize=9.55, textColor=HexColor(INK),
                           leading=13, splitLongWords=False)
    blocks = []
    for line in lines[3:-1]:
        if line.startswith("## "):
            blocks.append(("heading", line[3:], 0))
        else:
            item = line.startswith("- ")
            paragraph = Paragraph(typeset(line.removeprefix("- ")), style)
            _, height = paragraph.wrap(WIDTH - 2 * MARGIN - (11.2 if item else 0), HEIGHT)
            blocks.append(("item" if item else "body", paragraph, round(height / 13)))

    def positions(leading):
        baseline = 123
        prev = None
        for kind, value, rows in blocks:
            if prev:
                baseline += 23.5 if kind == "heading" else 16.5 if prev == "heading" else leading + (3.2 if kind == "item" else 6)
            yield kind, value, baseline
            baseline += max(0, rows - 1) * leading
            prev = kind

    leading = 14.1
    while list(positions(leading))[-1][2] + (blocks[-1][2] - 1) * leading > 748:
        leading -= .05
        if leading < 12.35:
            raise ValueError("Shorten the copy to keep the brief on one readable page.")
    style.leading = leading
    for kind, value, top in positions(leading):
        if kind == "heading":
            label(value, MARGIN, top, "Strong", 11.5, BLUE)
            continue
        indent = 11.2 if kind == "item" else 0
        if indent:
            page.setFillColor(HexColor("#E8A634"))
            page.circle(MARGIN + 2.6, HEIGHT - top + 2.35, 2.2, stroke=0, fill=1)
        _, height = value.wrap(WIDTH - 2 * MARGIN - indent, HEIGHT)
        value.drawOn(page, MARGIN + indent, HEIGHT - top + style.fontSize - height)

    for host, x in (("provian.ai", MARGIN), ("app.provian.ai", 94.3)):
        label(host, x, 779.25, "Inter", 8.5, ICE)
        page.linkURL(f"https://{host}/", (x, 9, x + pdfmetrics.stringWidth(host, "Inter", 8.5), 23))
    label("·", 85.8, 779.25, "Inter", 8.5, "#949EB4")
    label(lines[-1].rstrip(".").upper(), 497.75, 779.25, "Semibold", 8.5, GOLD, 71)
    page.showPage()
    page.save()
    SOURCE.with_suffix(".pdf").write_bytes(pdf.getvalue())


if __name__ == "__main__":
    render()
