"""
Générateur de PDF « maison » (pur Python, zéro dépendance).

Contrainte du projet : « from scratch » — pas de reportlab/weasyprint. On écrit
le fichier PDF 1.4 octet par octet (objets, table xref, trailer).

Pour un rendu soigné (et pas « terminal »), le texte courant est composé en
Helvetica, une police proportionnelle. Le retour à la ligne exige alors de
connaître la largeur réelle de chaque caractère : on embarque les métriques
officielles des polices « cœur » Adobe (Helvetica et Helvetica-Bold), en
unités de 1/1000 em. Les preuves techniques (requêtes/réponses) restent en
Courier (chasse fixe), ce qui est lisible pour du « code ».

Le texte est encodé en Windows-1252 (WinAnsi) pour conserver les accents
français ; les lettres accentuées ont, en Helvetica, la même largeur que leur
lettre de base (é = e, à = a, ç = c...), ce dont on se sert pour les mesurer.
"""

# ---- Géométrie (points PDF : 1 pt = 1/72 pouce), format A4 ----
PAGE_W, PAGE_H = 595.0, 842.0
MARGIN = 48.0

# ---- Palette (RGB 0..1) ----
INK = (0.12, 0.16, 0.22)
MUTED = (0.42, 0.45, 0.52)
FAINT = (0.60, 0.63, 0.70)
LINE = (0.88, 0.90, 0.92)
PANEL = (0.96, 0.97, 0.98)
BAND = (0.008, 0.039, 0.098)        # encre quasi noire (#020a19)
ACCENT = (0.0, 0.235, 0.961)        # bleu franc (#003cf5)
GREEN = (0.03, 0.42, 0.30)
GREEN_BG = (0.92, 0.97, 0.94)

# ---- Métriques Adobe Core (largeurs ASCII 32..126, unités/1000 em) ----
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333,
         278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278,
         584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
         500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944,
         667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556,
         278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
         278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_HELVB = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333,
          278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333,
          584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278,
          556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944,
          667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556,
          333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556,
          333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584]

# Accents français -> lettre de base (pour mesurer et, au besoin, remplacer)
_ACCENTS = dict(zip("àâäáãéèêëíìîïóòôöõúùûüçñÀÂÄÁÃÉÈÊËÍÌÎÏÓÒÔÖÕÚÙÛÜÇÑ",
                    "aaaaaeeeeiiiiooooouuuucnAAAAAEEEEIIIIOOOOOUUUUCN"))


def _dash(text: str) -> str:
    """Remplace les tirets cadratins/demi-cadratins (—, –) par une ponctuation
    ASCII lisible : on n'affiche jamais de trait cadratin dans le rapport."""
    text = str(text).replace(" — ", ", ").replace(" – ", ", ")
    text = text.replace("—", ", ").replace("–", "-")
    return text.replace("  ", " ").replace(" ,", ",")


def _esc(text: str) -> bytes:
    """Encode une chaîne en littéral PDF (WinAnsi + échappement \\ ( ))."""
    raw = _dash(text).encode("cp1252", "replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


class PDF:
    # clés de police internes
    HELV, BOLD, MONO = "F1", "F2", "F3"

    def __init__(self, width=PAGE_W, height=PAGE_H, margin=MARGIN, doc_title=""):
        self.w, self.h, self.margin = width, height, margin
        self.doc_title = doc_title
        self.pages, self._buf, self.y = [], None, 0.0
        self.add_page()

    # ------------------------------------------------------------ pages / curseur
    def add_page(self):
        self._buf = []
        self.pages.append(self._buf)
        self.y = self.h - self.margin

    def _ensure(self, needed):
        if self.y - needed < self.margin + 28:     # 28 = zone réservée au pied
            self.add_page()
            return True
        return False

    @property
    def _usable(self):
        return self.w - 2 * self.margin

    # ------------------------------------------------------------------ mesures
    def char_w(self, ch, bold=False):
        table = _HELVB if bold else _HELV
        o = ord(ch)
        if 32 <= o <= 126:
            return table[o - 32]
        base = _ACCENTS.get(ch)
        return table[ord(base) - 32] if base else 556

    def text_width(self, s, font, size):
        if font == self.MONO:
            return len(s) * size * 0.6              # Courier : chasse fixe exacte
        bold = (font == self.BOLD)
        return sum(self.char_w(c, bold) for c in s) * size / 1000.0

    def wrap(self, s, font, size, max_w):
        lines = []
        for para in str(s).split("\n"):
            cur = ""
            for word in para.split(" "):
                trial = word if not cur else cur + " " + word
                if self.text_width(trial, font, size) <= max_w:
                    cur = trial
                    continue
                if cur:
                    lines.append(cur)
                # mot seul trop long : coupe caractère par caractère
                while self.text_width(word, font, size) > max_w and len(word) > 1:
                    cut = len(word)
                    while cut > 1 and self.text_width(word[:cut], font, size) > max_w:
                        cut -= 1
                    lines.append(word[:cut])
                    word = word[cut:]
                cur = word
            lines.append(cur)
        return lines

    # --------------------------------------------------------------- primitives
    def rect(self, x, y, w, h, fill):
        r, g, b = fill
        self._buf.append(b"%.2f %.2f %.2f rg %.2f %.2f %.2f %.2f re f" % (r, g, b, x, y, w, h))

    def line(self, x1, y1, x2, y2, color=LINE, width=0.7):
        r, g, b = color
        self._buf.append(b"%.2f %.2f %.2f RG %.2f w %.2f %.2f m %.2f %.2f l S"
                         % (r, g, b, width, x1, y1, x2, y2))

    def text(self, x, y, s, size, font="F1", color=INK):
        r, g, b = color
        self._buf.append(b"BT /%s %.2f Tf %.3f %.3f %.3f rg %.2f %.2f Td (%s) Tj ET"
                         % (font.encode(), size, r, g, b, x, y, _esc(s)))

    def text_right(self, x_right, y, s, size, font="F1", color=INK):
        self.text(x_right - self.text_width(s, font, size), y, s, size, font, color)

    # ------------------------------------------------------------ blocs de haut niveau
    def header_band(self, title, sublines):
        bh = 92
        self.rect(0, self.h - bh, self.w, bh, BAND)
        self.rect(0, self.h - bh, self.w, 4, ACCENT)
        self.text(self.margin, self.h - 44, title, 21, self.BOLD, (1, 1, 1))
        yy = self.h - 62
        for s in sublines:
            self.text(self.margin, yy, s, 9, self.HELV, (0.78, 0.82, 0.90))
            yy -= 12.5
        self.y = self.h - bh - 22

    def hero(self, score, grade, level, color, kpis):
        """Panneau de synthèse : gros score à gauche, KPI à droite."""
        ph = 96
        self._ensure(ph)
        top = self.y
        self.rect(self.margin, top - ph, self._usable, ph, PANEL)
        self.rect(self.margin, top - ph, 4, ph, color)       # liseré coloré
        # score
        self.text(self.margin + 22, top - 50, "%g" % score, 40, self.BOLD, color)
        sw = self.text_width("%g" % score, self.BOLD, 40)
        self.text(self.margin + 26 + sw, top - 40, "/100", 12, self.HELV, INK)
        self.text(self.margin + 22, top - 68, f"{grade} . {level}", 11, self.BOLD, color)
        self.text(self.margin + 22, top - 84, "Score de risque global", 9, self.HELV, INK)
        # KPI (à droite)
        kx = self.margin + self._usable - 300
        for i, (big, lab) in enumerate(kpis):
            x = kx + i * 100
            self.text(x, top - 40, str(big), 22, self.BOLD, INK)
            for j, l in enumerate(self.wrap(lab, self.HELV, 8, 92)):
                self.text(x, top - 54 - j * 10, l, 8, self.HELV, INK)
        self.y = top - ph - 6

    def triage(self, cells):
        """Bandeau de triage : par gravité, un chiffre coloré + un libellé en
        encre, sans pastille. cells : liste de (nombre, libellé, couleur)."""
        if not cells:
            return
        self._ensure(34)
        self.y -= 30
        cw = self._usable / len(cells)
        baseline = self.y
        for i, (num, lab, col) in enumerate(cells):
            x = self.margin + i * cw
            self.text(x, baseline + 8, str(num), 17, self.BOLD, col)
            self.text(x, baseline - 5, lab, 8.5, self.BOLD, INK)
        self.line(self.margin, self.y - 12, self.margin + self._usable, self.y - 12, LINE, 0.7)
        self.y -= 14

    def heading(self, s, size=13, gap=16):
        self._ensure(size + gap + 8)
        self.y -= gap
        self.text(self.margin, self.y, s, size, self.BOLD, INK)
        self.y -= 6
        self.line(self.margin, self.y, self.margin + self._usable, self.y, LINE, 1.0)
        self.y -= 8

    def subheading(self, s, right=""):
        self._ensure(26)
        self.y -= 20
        self.rect(self.margin, self.y - 3, 3, 15, ACCENT)
        self.text(self.margin + 10, self.y, s, 11.5, self.BOLD, INK)
        if right:
            self.text_right(self.margin + self._usable, self.y, right, 9, self.HELV, MUTED)
        self.y -= 8

    def paragraph(self, s, size=9.5, font="F1", color=INK, indent=0, gap=3, leading=1.4):
        lh = size * leading
        for line in self.wrap(s, font, size, self._usable - indent):
            self._ensure(lh)
            self.y -= lh
            self.text(self.margin + indent, self.y, line, size, font, color)
        self.y -= gap

    def bars(self, rows):
        """rows : liste de (label, valeur, max, couleur)."""
        for label, val, mx, color in rows:
            self._ensure(16)
            self.y -= 16
            lab_w, track_w, h = 140, self._usable - 140 - 34, 9
            self.text(self.margin, self.y, str(label), 8.5, self.HELV, INK)
            tx = self.margin + lab_w
            self.rect(tx, self.y - 1, track_w, h, (0.91, 0.92, 0.94))
            frac = (val / mx) if mx else 0
            if frac > 0:
                self.rect(tx, self.y - 1, max(1.5, track_w * frac), h, color)
            self.text_right(self.margin + self._usable, self.y, str(val), 8.5, self.BOLD, MUTED)

    def finding(self, sev_label, sev_color, title, cvss, signals, url, desc, evidence, reco):
        """Carte de vulnérabilité, dans l'ordre de lecture d'un analyste :
        gravité + score, puis urgence / facilité de correction / référentiels,
        description, REMÉDIATION mise en avant, et enfin la preuve (repliée dans
        la version web, compacte ici)."""
        pad, bar_w = 10, 4
        innerx = self.margin + bar_w + pad
        innerw = self._usable - bar_w - 2 * pad

        # 1) pré-mesure
        parts = []
        def add(kind, lines, size, lead, extra=0):
            parts.append((kind, lines, size, lead))
            return len(lines) * size * lead + extra

        total = pad
        total += add("head", [sev_label], 8.5, 1.0, extra=6)
        total += add("title", self.wrap(title, self.BOLD, 10.5, innerw - 54), 10.5, 1.3, extra=3)
        if signals:
            total += add("sig", self.wrap(signals, self.HELV, 8, innerw), 8, 1.4, extra=5)
        if desc:
            total += add("desc", self.wrap(desc, self.HELV, 9, innerw), 9, 1.4, extra=5)
        if reco:
            total += add("reco", self.wrap(reco, self.HELV, 8.5, innerw - 16), 8.5, 1.4, extra=32)
        proof_lines = []
        if url:
            proof_lines += self.wrap(url, self.MONO, 7.5, innerw - 14)
        if evidence:
            proof_lines += self.wrap(evidence, self.MONO, 7.5, innerw - 14)
        if proof_lines:
            total += add("proof", proof_lines, 7.5, 1.4, extra=30)
        total += pad

        # 2) saut de page si nécessaire
        if self.y - total < self.margin + 28 and total < (self.h - 2 * self.margin - 40):
            self.add_page()

        top = self.y
        box_h = min(total, top - self.margin - 28)
        self.rect(self.margin, top - box_h, self._usable, box_h, (0.995, 0.996, 0.997))
        self.rect(self.margin, top - box_h, bar_w, box_h, sev_color)

        # 3) dessin
        self.y = top - pad
        for kind, lines, size, lead in parts:
            if kind == "head":
                self.y -= 10
                self.text(innerx, self.y, sev_label, 8.5, self.BOLD, sev_color)
                if cvss:
                    self.text_right(self.margin + self._usable - pad, self.y, cvss, 9, self.BOLD, INK)
                self.y -= 6
                continue
            if kind == "reco":
                self.y -= 7                                   # espace avant le bloc
                rh = len(lines) * size * lead + 20
                rect_top = self.y
                self.rect(innerx, rect_top - rh, innerw, rh, PANEL)
                self.rect(innerx, rect_top - rh, 2.5, rh, ACCENT)   # liseré bleu
                self.y = rect_top - 13
                self.text(innerx + 9, self.y, "Remediation", 8, self.BOLD, ACCENT)
                for ln in lines:
                    self.y -= size * lead
                    self.text(innerx + 9, self.y, ln, size, self.HELV, INK)
                self.y = rect_top - rh - 4
                continue
            if kind == "proof":
                self.y -= 9
                self.text(innerx, self.y, "Preuve technique", 7.5, self.BOLD, MUTED)
                self.y -= 4
                eh = len(lines) * size * lead + 10
                rect_top = self.y
                self.rect(innerx, rect_top - eh, innerw, eh, (0.93, 0.94, 0.96))
                for ln in lines:
                    self.y -= size * lead
                    self.text(innerx + 7, self.y, ln, size, self.MONO, MUTED)
                self.y = rect_top - eh - 2
                continue
            font = self.BOLD if kind == "title" else self.HELV
            color = INK if kind == "title" else INK
            for ln in lines:
                self.y -= size * lead
                self.text(innerx, self.y, ln, size, font, color)
            self.y -= 4
        self.y = top - box_h - 8

    def spacer(self, h=8):
        self.y -= h

    # --------------------------------------------------------------- pied de page
    def _footer(self, page_ops, pageno, total):
        saved = self._buf
        self._buf = page_ops
        self.line(self.margin, self.margin + 18, self.margin + self._usable, self.margin + 18, LINE, 0.7)
        self.text(self.margin, self.margin + 6,
                  "Automatic Attacks Simulation - ISEP, Securite Logicielle",
                  7.5, self.HELV, FAINT)
        self.text_right(self.margin + self._usable, self.margin + 6,
                        f"Page {pageno} / {total}", 7.5, self.HELV, FAINT)
        self._buf = saved

    # ------------------------------------------------------------- sérialisation
    def output(self) -> bytes:
        total = len(self.pages)
        for i, page in enumerate(self.pages, start=1):
            self._footer(page, i, total)

        objects = []

        def add(obj):
            objects.append(obj)
            return len(objects)

        f_h = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f_b = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        f_c = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        catalog_no = add(None)
        pages_no = add(None)
        info_no = add(b"<< /Producer (auto-attacks-sim - pdfwriter maison) /Title (%s) >>"
                      % _esc(self.doc_title or "Rapport de securite"))

        page_nos, content_nos = [], []
        for ops in self.pages:
            stream = b"\n".join(ops)
            content = (b"<< /Length %d >>\nstream\n" % len(stream)) + stream + b"\nendstream"
            content_nos.append(add(content))
            page_nos.append(add(None))

        res = b"<< /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> >>" % (f_h, f_b, f_c)
        for pno, cno in zip(page_nos, content_nos):
            objects[pno - 1] = (b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %g %g] "
                                b"/Resources %s /Contents %d 0 R >>"
                                % (pages_no, self.w, self.h, res, cno))
        kids = b" ".join(b"%d 0 R" % n for n in page_nos)
        objects[pages_no - 1] = b"<< /Type /Pages /Count %d /Kids [%s] >>" % (len(page_nos), kids)
        objects[catalog_no - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_no

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
        xref_pos = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        for off in offsets:
            out += b"%010d 00000 n \n" % off
        out += (b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                % (len(objects) + 1, catalog_no, info_no, xref_pos))
        return bytes(out)
