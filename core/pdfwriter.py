"""
Générateur de PDF « maison » (pur Python, zéro dépendance).

Pourquoi réinventer la roue ? La contrainte du projet est « from scratch » :
pas d'outil ni de bibliothèque externe (pas de reportlab, pas de weasyprint).
Jusqu'ici l'« export PDF » du rapport n'était que l'impression navigateur
(window.print). Ici on écrit un vrai fichier .pdf, octet par octet, en suivant
la structure du format PDF 1.4.

Ce qu'on produit est volontairement simple mais correct :
  - un en-tête %PDF-1.4
  - des objets : catalogue, arbre de pages, polices (cœur PDF, non embarquées),
    et pour chaque page un flux de contenu (texte + rectangles)
  - une table de références croisées (xref) avec les offsets en octets
  - un trailer qui pointe vers le catalogue

Choix assumé pour la soutenance : le texte qui doit « revenir à la ligne » est
écrit en Courier (police à chasse fixe, livrée par tout lecteur PDF). Comme
chaque caractère fait exactement 0,6 em de large, le retour à la ligne se
calcule sans table de métriques. Les titres, eux, tiennent sur une ligne et
utilisent Helvetica-Bold. Le texte est encodé en Windows-1252 (WinAnsi) pour
garder les accents français.

API de haut niveau (voir core/report.py pour l'usage) :
    pdf = PDF()
    pdf.title_block("Rapport", ["ligne 1", "ligne 2"])
    pdf.heading("Section")
    pdf.paragraph("du texte ...")
    pdf.bar("Critique", 3, 10, (0.5, 0.1, 0.1))
    data = pdf.output()          # -> bytes, à écrire en mode binaire
"""

# Dimensions A4 en points PDF (1 pt = 1/72 pouce)
PAGE_W, PAGE_H = 595.0, 842.0
MARGIN = 50.0

# Largeur d'un caractère Courier = 0,6 * taille de police (chasse fixe)
COURIER_RATIO = 0.6


def _esc(text: str) -> bytes:
    """Encode une chaîne pour un littéral PDF : WinAnsi + échappement ( ) \\."""
    raw = text.encode("cp1252", "replace")
    return (raw.replace(b"\\", b"\\\\")
               .replace(b"(", b"\\(")
               .replace(b")", b"\\)"))


class PDF:
    def __init__(self, width=PAGE_W, height=PAGE_H, margin=MARGIN):
        self.w, self.h, self.margin = width, height, margin
        self.pages = []            # chaque page = liste d'opérateurs (bytes)
        self._buf = None           # flux de la page courante
        self.y = 0.0               # curseur vertical (haut -> bas)
        self.add_page()

    # ------------------------------------------------------------------ pages
    def add_page(self):
        self._buf = []
        self.pages.append(self._buf)
        self.y = self.h - self.margin

    def _ensure(self, needed):
        """Passe à une nouvelle page s'il ne reste pas `needed` points en bas."""
        if self.y - needed < self.margin:
            self.add_page()

    @property
    def _usable(self):
        return self.w - 2 * self.margin

    # ------------------------------------------------------------- primitives
    def _draw_text(self, x, y, s, size, font="F1", color=(0, 0, 0)):
        r, g, b = color
        self._buf.append(
            b"BT /%s %g Tf %g %g %g rg %g %g Td (%s) Tj ET"
            % (font.encode(), size, r, g, b, x, y, _esc(s))
        )

    def rect(self, x, y, w, h, fill):
        r, g, b = fill
        self._buf.append(b"%g %g %g rg %g %g %g %g re f" % (r, g, b, x, y, w, h))

    # -------------------------------------------------------- découpe de texte
    def _wrap(self, s, size, max_w):
        """Découpe `s` en lignes qui tiennent dans max_w (Courier, chasse fixe)."""
        cpl = max(1, int(max_w / (size * COURIER_RATIO)))
        lines = []
        for para in str(s).split("\n"):
            words, cur = para.split(" "), ""
            for wd in words:
                while len(wd) > cpl:                 # mot plus long qu'une ligne
                    if cur:
                        lines.append(cur)
                        cur = ""
                    lines.append(wd[:cpl])
                    wd = wd[cpl:]
                if not cur:
                    cur = wd
                elif len(cur) + 1 + len(wd) <= cpl:
                    cur += " " + wd
                else:
                    lines.append(cur)
                    cur = wd
            lines.append(cur)
        return lines

    # --------------------------------------------------------- blocs de haut niveau
    def title_block(self, title, sublines):
        self.rect(0, self.h - 90, self.w, 90, (0.12, 0.16, 0.23))
        self._draw_text(self.margin, self.h - 50, title, 20, font="F2",
                        color=(1, 1, 1))
        yy = self.h - 68
        for line in sublines:
            self._draw_text(self.margin, yy, line, 9, color=(0.85, 0.87, 0.9))
            yy -= 12
        self.y = self.h - 110

    def heading(self, s, size=14, gap=10):
        self._ensure(size + gap + 6)
        self.y -= gap
        self._draw_text(self.margin, self.y, s, size, font="F2",
                        color=(0.12, 0.16, 0.23))
        self.y -= 4
        self.rect(self.margin, self.y, self._usable, 1.2, (0.80, 0.82, 0.85))
        self.y -= (size * 0.4 + 4)

    def paragraph(self, s, size=10, color=(0.12, 0.14, 0.18), indent=0, gap=3):
        lh = size * 1.45
        for line in self._wrap(s, size, self._usable - indent):
            self._ensure(lh)
            self.y -= lh
            self._draw_text(self.margin + indent, self.y, line, size, color=color)
        self.y -= gap

    def label_value(self, label, value, size=10):
        """Une ligne 'Label : valeur' avec le label en gras."""
        lh = size * 1.5
        self._ensure(lh)
        self.y -= lh
        self._draw_text(self.margin, self.y, label, size, font="F2",
                        color=(0.3, 0.33, 0.4))
        lab_w = (len(label) + 1) * size * COURIER_RATIO
        self._draw_text(self.margin + lab_w, self.y, str(value), size)

    def chip(self, text, fill, text_color=(1, 1, 1), size=9):
        """Petite étiquette colorée (badge de gravité). Renvoie sa largeur."""
        pad = 4
        tw = len(text) * size * COURIER_RATIO
        box_w = tw + 2 * pad
        self._ensure(size + 8)
        self.y -= (size + 6)
        self.rect(self.margin, self.y - 2, box_w, size + 6, fill)
        self._draw_text(self.margin + pad, self.y + 2, text, size, color=text_color)
        return box_w

    def bar(self, label, value, maxv, color, size=9):
        """Barre horizontale 'label [####    ] valeur'."""
        lh = 15
        self._ensure(lh)
        self.y -= lh
        lab_w, track_w, track_h = 150, self._usable - 150 - 40, 9
        self._draw_text(self.margin, self.y, str(label)[:24], size)
        tx = self.margin + lab_w
        self.rect(tx, self.y - 1, track_w, track_h, (0.90, 0.91, 0.93))
        frac = (value / maxv) if maxv else 0
        if frac > 0:
            self.rect(tx, self.y - 1, max(1.0, track_w * frac), track_h, color)
        self._draw_text(tx + track_w + 6, self.y, str(value), size,
                        color=(0.4, 0.43, 0.5))

    def spacer(self, h=8):
        self.y -= h

    # ------------------------------------------------------------- sérialisation
    def output(self) -> bytes:
        objects = []               # liste de bytes, 1 par objet (indices 1..n)

        def add(obj):
            objects.append(obj)
            return len(objects)     # numéro d'objet (1-based)

        # Polices « cœur PDF » (non embarquées), encodage WinAnsi pour les accents
        f_courier = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier "
                        b"/Encoding /WinAnsiEncoding >>")
        f_helvb = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
                      b"/Encoding /WinAnsiEncoding >>")

        catalog_no = add(None)      # placeholders, remplis plus bas
        pages_no = add(None)

        page_nos, content_nos = [], []
        for ops in self.pages:
            stream = b"\n".join(ops)
            content = (b"<< /Length %d >>\nstream\n" % len(stream)) + stream + b"\nendstream"
            content_nos.append(add(content))
            page_nos.append(add(None))

        # Objets page (maintenant qu'on connaît leurs numéros)
        res = (b"<< /Font << /F1 %d 0 R /F2 %d 0 R >> >>" % (f_courier, f_helvb))
        for pno, cno in zip(page_nos, content_nos):
            objects[pno - 1] = (
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %g %g] "
                b"/Resources %s /Contents %d 0 R >>"
                % (pages_no, self.w, self.h, res, cno)
            )
        kids = b" ".join(b"%d 0 R" % n for n in page_nos)
        objects[pages_no - 1] = (
            b"<< /Type /Pages /Count %d /Kids [%s] >>" % (len(page_nos), kids))
        objects[catalog_no - 1] = (
            b"<< /Type /Catalog /Pages %d 0 R >>" % pages_no)

        # Assemblage + table xref
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % i + obj + b"\nendobj\n"

        xref_pos = len(out)
        out += b"xref\n0 %d\n" % (len(objects) + 1)
        out += b"0000000000 65535 f \n"
        for off in offsets:
            out += b"%010d 00000 n \n" % off
        out += (b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                % (len(objects) + 1, catalog_no, xref_pos))
        return bytes(out)
