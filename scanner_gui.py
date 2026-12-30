#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SecureShield — interface graphique (tkinter) du scanner statique.


Usage :
    python3 scanner_gui.py [fichier]
"""

from __future__ import annotations

import datetime
import hashlib
import os
import sys
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

# Moteur d'analyse : même dossier que ce script
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from virus_scanner import (  # noqa: E402
    BatchStaticScanner, RULES, ScanReport, render_json,
)

APP_NAME = "SecureShield"
VERSION = "1.0.0"
NB_RULES = len(RULES) + 1          # + R16 (heuristique variables mortes)
FONT = "DejaVu Sans"
FONT_MONO = "DejaVu Sans Mono"

COLORS = {
    "background": "#F5F7FB",       # fond de page (gris très clair)
    "white": "#FFFFFF",
    "primary": "#1769E0",
    "primary_hover": "#0D55C5",
    "secondary": "#E8F0FE",
    "text": "#172B4D",
    "muted": "#718096",
    "border": "#E4EAF4",
    "green": "#16A765",
    "red": "#DC4545",
    "orange": "#E99A27",
    "light_green": "#E7F7EF",
    "light_red": "#FCEAEA",
    # teintes de la maquette (cartes, pastilles, pistes de jauge)
    "soft": "#EEF3FB",
    "soft_blue": "#E8F0FE",
    "soft_green": "#E4F6EC",
    "soft_red": "#FCE9E9",
    "soft_orange": "#FDF1DF",
    "nav_active": "#E9F1FF",
    "track": "#E9EDF5",
}

SEV_COLORS = {5: COLORS["red"], 4: COLORS["orange"], 3: "#B8860B",
              2: COLORS["primary"], 1: COLORS["muted"]}
SEV_NAMES = {5: "CRITIQUE", 4: "ÉLEVÉ", 3: "MOYEN", 2: "FAIBLE", 1: "INFO"}
# Teintes claires pour surligner une ligne détectée dans le code
SEV_TINTS = {5: "#FDECEC", 4: "#FDF3E3", 3: "#FDF8E5",
             2: "#EAF2FD", 1: "#F2F5FA"}
FOCUS_TINT = "#D7E6FF"
VERDICT_COLORS = {
    "MALVEILLANT": COLORS["red"],
    "SUSPECT": COLORS["orange"],
    "PEU SUSPECT": "#B8860B",
    "PROPRE": COLORS["green"],
}


# --------------------------------------------------------------------------
# Composants de la maquette : cartes arrondies, pastilles, jauges, icônes
# --------------------------------------------------------------------------

def rounded_rect(canvas, x1, y1, x2, y2, r=16, **kw):
    """Rectangle à coins arrondis (polygon lissé) tracé sur un canvas."""
    r = max(1, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r,
           x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
           x1, y2, x1, y2 - r, x1, y1 + r, x1, y1, x1 + r, y1]
    return canvas.create_polygon(pts, smooth=True, **kw)


class Card(tk.Frame):
    """Carte blanche à coins arrondis.

    Technique : un canvas plein format dessine le rectangle arrondi,
    puis le contenu est packé avec un padding égal au rayon — le carré
    opaque du contenu reste ainsi toujours à l'intérieur de la courbe.
    """

    def __init__(self, parent, r=16, fill=None, outline=None):
        page = parent.cget("bg")
        super().__init__(parent, bg=page)
        self._r = r
        self._fill = fill or COLORS["white"]
        self._outline = outline or COLORS["border"]
        self.canvas = tk.Canvas(self, bg=page, highlightthickness=0, bd=0)
        self.canvas.place(relwidth=1, relheight=1)
        self.body = tk.Frame(self, bg=self._fill)
        self.body.pack(fill="both", expand=True, padx=r, pady=r)
        self.canvas.bind("<Configure>", self._redraw)

    def _redraw(self, _event=None):
        w, h = self.canvas.winfo_width(), self.canvas.winfo_height()
        if w < 8 or h < 8:
            return
        self.canvas.delete("card")
        rounded_rect(self.canvas, 1, 1, w - 2, h - 2, self._r,
                     fill=self._fill, outline=self._outline,
                     width=1, tags="card")


class Pill(tk.Frame):
    """Pastille d'état arrondie (texte foncé sur fond coloré)."""

    def __init__(self, parent, text, fg, bg, size=9, padx=11, pady=3):
        page = parent.cget("bg")
        super().__init__(parent, bg=page)
        self._bg = bg
        self._r = 99
        self.canvas = tk.Canvas(self, bg=page, highlightthickness=0, bd=0)
        self.canvas.place(relwidth=1, relheight=1)
        tk.Label(self, text=text, bg=bg, fg=fg,
                 font=(FONT, size, "bold")).pack(padx=padx, pady=pady)
        self.canvas.bind("<Configure>", self._redraw)

    def _redraw(self, _event=None):
        w, h = self.canvas.winfo_width(), self.canvas.winfo_height()
        if w < 6 or h < 6:
            return
        self.canvas.delete("pill")
        rounded_rect(self.canvas, 0, 0, w - 1, h - 1, h / 2,
                     fill=self._bg, outline="", tags="pill")


class Donut(tk.Canvas):
    """Jauge circulaire (piste + arc de progression + valeur au centre)."""

    def __init__(self, parent, size=134, thickness=14, bg=None, **kw):
        page = bg or parent.cget("bg")
        super().__init__(parent, width=size, height=size, bg=page,
                         highlightthickness=0, bd=0, **kw)
        self.size = size
        self.thickness = thickness
        self._value = None
        self._color = COLORS["green"]
        self._sub = ""

    def set(self, value, color=None, sub=""):
        """value : 0-100, ou None (aucune analyse)."""
        self._value = value
        if color:
            self._color = color
        self._sub = sub
        self.redraw()

    def redraw(self):
        self.delete("all")
        s, t = self.size, self.thickness
        m = t / 2 + 2
        box = (m, m, s - m, s - m)
        # piste
        self.create_arc(box, start=90, extent=359.9, style="arc",
                        outline=COLORS["track"], width=t)
        if self._value is not None:
            pct = max(0.0, min(100.0, float(self._value)))
            if pct >= 100:
                extent = 359.9
            elif pct <= 0:
                # petit arc : la couleur du risque reste visible
                extent = 3.0
            else:
                extent = pct * 3.6
            if extent > 0.2:
                self.create_arc(box, start=90, extent=extent, style="arc",
                                outline=self._color, width=t)
            center = f"{int(round(pct))}%"
        else:
            center = "—"
        self.create_text(s / 2, s / 2 - 6, text=center, font=(FONT, 24, "bold"),
                         fill=COLORS["text"])
        if self._sub:
            self.create_text(s / 2, s / 2 + 20, text=self._sub,
                             font=(FONT, 8), fill=COLORS["muted"])


class Icon(tk.Canvas):
    """Petite icône vectorielle (la maquette n'utilise pas de police emoji)."""

    def __init__(self, parent, kind, size=18, color=None, bg=None):
        page = bg or parent.cget("bg")
        super().__init__(parent, width=size, height=size, bg=page,
                         highlightthickness=0, bd=0)
        self._kind = kind
        self._size = size
        self._color = color or COLORS["muted"]
        self.redraw()

    def set_color(self, color):
        self._color = color
        self.redraw()

    def redraw(self):
        self.delete("all")
        s, c = self._size, self._color
        k = self._kind
        w = max(1.4, s / 9)
        if k == "grid":                      # tableau de bord
            u, g = s * 0.42, s * 0.16
            for dx, dy in ((0, 0), (u + g, 0), (0, u + g), (u + g, u + g)):
                self.create_rectangle(dx, dy, dx + u, dy + u,
                                      outline=c, width=w)
        elif k == "scan":                    # loupe
            r = s * 0.32
            self.create_oval(s * 0.12, s * 0.12, s * 0.12 + 2 * r,
                             s * 0.12 + 2 * r, outline=c, width=w)
            self.create_line(s * 0.12 + 2 * r * 0.74, s * 0.12 + 2 * r * 0.74,
                             s * 0.9, s * 0.9, fill=c, width=w * 1.3)
        elif k == "clock":                   # historique
            m = s * 0.1
            self.create_oval(m, m, s - m, s - m, outline=c, width=w)
            cx = cy = s / 2
            self.create_line(cx, cy, cx, cy - s * 0.26, fill=c, width=w)
            self.create_line(cx, cy, cx + s * 0.2, cy + s * 0.08,
                             fill=c, width=w)
        elif k == "sliders":                 # paramètres
            for i, y in enumerate((s * 0.24, s * 0.5, s * 0.76)):
                self.create_line(s * 0.1, y, s * 0.9, y, fill=c, width=w)
                kx = s * (0.32, 0.66, 0.44)[i]
                self.create_oval(kx - w, y - w, kx + w, y + w,
                                 fill=c, outline=c)
        elif k == "info":                    # à propos
            m = s * 0.1
            self.create_oval(m, m, s - m, s - m, outline=c, width=w)
            cx = s / 2
            self.create_line(cx, s * 0.44, cx, s * 0.74, fill=c, width=w)
            self.create_oval(cx - w * 0.7, s * 0.26, cx + w * 0.7,
                             s * 0.26 + w * 1.4, fill=c, outline=c)
        elif k == "shield":                  # logo
            cx = s / 2
            pts = [cx, s * 0.06, s * 0.9, s * 0.26, s * 0.86, s * 0.62,
                   cx, s * 0.96, s * 0.14, s * 0.62, s * 0.1, s * 0.26]
            self.create_polygon(pts, outline=c, width=w, smooth=True)
            self.create_line(cx, s * 0.34, cx, s * 0.66, fill=c, width=w)
            self.create_line(s * 0.34, s * 0.5, s * 0.66, s * 0.5,
                             fill=c, width=w)
        elif k == "file":
            self.create_rectangle(s * 0.2, s * 0.08, s * 0.8, s * 0.92,
                                  outline=c, width=w)
            for y in (0.3, 0.46, 0.62):
                self.create_line(s * 0.32, s * y, s * 0.68, s * y,
                                 fill=c, width=w * 0.8)
        elif k == "chart":
            base = s * 0.86
            for i, h in enumerate((0.3, 0.55, 0.4, 0.72)):
                x = s * (0.16 + i * 0.2)
                self.create_rectangle(x, base - s * h, x + s * 0.12, base,
                                      fill=c, outline=c)


def shorten(text: str, n: int = 42) -> str:
    """Raccourcit un chemin pour l'affichage (… au milieu)."""
    text = str(text)
    if len(text) <= n:
        return text
    head = (n - 1) // 2
    return f"{text[:head]}…{text[-(n - 1 - head):]}"


class NavRow(tk.Frame):
    """Ligne de navigation : fond arrondi, icône vectorielle, libellé.

    Trois états : normal, survolé, actif — plus un mode « compact »
    (icône seule) pour les fenêtres étroites.
    """

    def __init__(self, parent, text, kind, command):
        page = parent.cget("bg")
        super().__init__(parent, bg=page, cursor="hand2")
        self._text = text
        self._active = False
        self._hover = False
        self._compact = False
        self._bg = page
        self.canvas = tk.Canvas(self, bg=page, highlightthickness=0, bd=0)
        self.canvas.place(relwidth=1, relheight=1)
        inner = tk.Frame(self, bg=page)
        inner.pack(fill="both", expand=True, padx=10, pady=8)
        self.icon = Icon(inner, kind, size=17, bg=page)
        self.icon.pack(side="left", padx=(7, 0))
        self.label = tk.Label(inner, text=text, bg=page, fg=COLORS["muted"],
                              font=(FONT, 10, "bold"), anchor="w")
        self.label.pack(side="left", padx=(11, 4), fill="x", expand=True)
        for w in (self, inner, self.label):
            w.bind("<Button-1>", lambda e: command())
            w.bind("<Enter>", self._enter)
            w.bind("<Leave>", self._leave)
        self.canvas.bind("<Configure>", self._redraw)

    # ---- états ----
    def set_active(self, on: bool):
        self._active = on
        self._refresh()

    def set_compact(self, on: bool):
        if on == self._compact:
            return
        self._compact = on
        if on:
            self.label.pack_forget()
            self.icon.pack(padx=(7, 7))
        else:
            self.icon.pack_forget()
            self.icon.pack(side="left", padx=(7, 0))
            self.label.pack(side="left", padx=(11, 4), fill="x", expand=True)
        self._refresh()

    def _enter(self, _e=None):
        self._hover = True
        self._refresh()

    def _leave(self, _e=None):
        self._hover = False
        self._refresh()

    def _refresh(self):
        if self._active:
            bg = COLORS["nav_active"]
            fg, ic = COLORS["primary"], COLORS["primary"]
        elif self._hover:
            bg = "#F4F7FD"
            fg, ic = COLORS["text"], COLORS["text"]
        else:
            bg = self._page_bg()
            fg, ic = COLORS["muted"], COLORS["muted"]
        if bg != self._bg:
            self._bg = bg
            self.configure(bg=bg)
            self.label.configure(bg=bg, fg=fg)
            self.icon.configure(bg=bg)
            self.icon.set_color(ic)
            self._redraw()

    def _page_bg(self):
        return self.master.cget("bg")

    def _redraw(self, _e=None):
        w, h = self.canvas.winfo_width(), self.canvas.winfo_height()
        if w < 6 or h < 6:
            return
        self.canvas.delete("nav")
        rounded_rect(self.canvas, 0, 0, w - 1, h - 1, 9,
                     fill=self._bg, outline="", tags="nav")


# --------------------------------------------------------------------------
# Utilitaires
# --------------------------------------------------------------------------

def scan_text(text: str, display_name: str) -> ScanReport:
    """Analyse un code collé (fichier temporaire jetable)."""
    fd, tmp = tempfile.mkstemp(suffix=".bat", prefix="scan_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        report = BatchStaticScanner(tmp).scan()
        report.file = display_name
        return report
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def identify_file(path: str) -> str:
    """Type de fichier par magic bytes (+ classement des scripts texte)."""
    with open(path, "rb") as fh:
        magic = fh.read(16)
    if magic.startswith(b"MZ"):
        return "Exécutable Windows (PE)"
    if magic.startswith(b"\x7fELF"):
        return "Exécutable Linux (ELF)"
    if magic.startswith(b"%PDF"):
        return "Document PDF"
    if magic.startswith(b"PK\x03\x04"):
        return "Archive ZIP / DOCX / APK"
    if magic.startswith(b"\x89PNG"):
        return "Image PNG"
    if magic.startswith(b"\xff\xd8\xff"):
        return "Image JPEG"
    if b"\x00" not in magic:
        return "Script texte"
    return "Type inconnu ou non identifié"


def is_text_file(path: str) -> bool:
    with open(path, "rb") as fh:
        return b"\x00" not in fh.read(8192)


def basic_indicators(ext: str, ftype: str) -> list[str]:
    """Indicateurs basiques (indépendants des 25 règles)."""
    out = []
    if ext in (".bat", ".cmd", ".batch", ".vbs", ".ps1", ".scr",
               ".js", ".py", ".sh", ".bash"):
        out.append("Extension de script : fichier potentiellement "
                   "exécutable à l'ouverture.")
    if ftype == "Type inconnu ou non identifié":
        out.append("Type de fichier non identifié.")
    if ftype.startswith("Exécutable"):
        out.append("Binaire exécutable détecté (analyse par règles "
                   "réservée aux scripts texte).")
    return out


def verdict_color(verdict: str) -> str:
    for key, color in VERDICT_COLORS.items():
        if verdict.startswith(key):
            return color
    if verdict == "Suspect":
        return COLORS["orange"]
    return COLORS["muted"]


def score_color(score: int | None) -> str:
    if score is None:
        return COLORS["muted"]
    if score >= 70:
        return COLORS["red"]
    if score >= 40:
        return COLORS["orange"]
    if score > 0:
        return "#B8860B"
    return COLORS["green"]


# --------------------------------------------------------------------------
# Application
# --------------------------------------------------------------------------

class SecureShield:

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"{APP_NAME} v{VERSION} — Scanner statique")
        self.root.geometry("1180x760")
        self.root.minsize(440, 560)
        self.root.configure(bg=COLORS["background"])

        # état d'analyse (persiste d'une page à l'autre)
        self.history: list[dict] = []
        self.current_file: str | None = None
        self.current_code: str | None = None
        self.current_report: ScanReport | None = None
        self.current_meta: dict | None = None
        self.active_page = "Dashboard"

        # préférences (session)
        self.auto_scan = tk.BooleanVar(value=False)
        self.notifications = tk.BooleanVar(value=True)

        # handlers <Configure> cumulatifs (Tk remplace le binding précédent)
        self._resize_handlers: dict[int, list] = {}

        self._setup_styles()
        self.build_layout()
        self.show_page("Dashboard")

    # ==================== UI COMPONENTS ====================

    def create_label(self, parent, text, size=11, color=None,
                     bold=False, **kwargs):
        # un kwarg 'font' explicite (ex. monospace) prime sur la taille
        font = kwargs.pop("font",
                          (FONT, size, "bold" if bold else "normal"))
        return tk.Label(
            parent,
            text=text,
            font=font,
            fg=color or COLORS["text"],
            bg=kwargs.pop("bg", COLORS["white"]),
            **kwargs
        )

    def create_button(self, parent, text, command,
                      primary=False, width=None):
        bg = COLORS["primary"] if primary else COLORS["white"]
        fg = "white" if primary else COLORS["text"]
        kw = {}
        if not primary:
            # bouton secondaire : filet clair pour rester lisible sur carte blanche
            kw = {"highlightthickness": 1,
                  "highlightbackground": COLORS["border"],
                  "highlightcolor": COLORS["primary"]}
        return tk.Button(
            parent,
            text=text,
            command=command,
            font=(FONT, 10, "bold"),
            bg=bg,
            fg=fg,
            activebackground=COLORS["primary_hover"] if primary
            else COLORS["secondary"],
            activeforeground="white" if primary else COLORS["primary"],
            relief="flat",
            bd=0,
            padx=17,
            pady=10,
            cursor="hand2",
            width=width,
            **kw
        )

    def create_card(self, parent, r=16, fill=None, outline=None):
        """Carte à coins arrondis (composant de la maquette)."""
        return Card(parent, r=r, fill=fill, outline=outline)

    # ==================== AIDES RESPONSIVES ====================

    def _add_resize(self, parent, fn):
        """Ajoute un handler <Configure> SANS écraser les précédents.

        Tk ne garde qu'un binding par séquence : sans ce registre, un
        second appel (wraplength + repli de mise en page) annulerait le
        premier.
        """
        key = id(parent)
        handlers = self._resize_handlers.setdefault(key, [])
        if not handlers:
            def dispatch(event, key=key):
                for fn2 in list(self._resize_handlers.get(key, ())):
                    fn2(event)
            parent.bind("<Configure>", dispatch)
        handlers.append(fn)

    def _resp(self, parent, threshold, wide, narrow,
              on_wide=None, on_narrow=None):
        """Re-pack automatique selon la largeur disponible.

        wide / narrow : liste de (widget, side, kwargs)
        (Hyprland tuile les fenêtres — la largeur réelle varie beaucoup).
        on_wide / on_narrow : callbacks optionnels appelés à chaque
        bascule (ex. raccourcir les libellés de la nav).
        """
        all_widgets = list({id(w): w for w, _, _ in wide + narrow}.values())
        state = {"narrow": None}

        def handler(event):
            n = event.width < threshold
            if n == state["narrow"]:
                return
            state["narrow"] = n
            for w in all_widgets:
                w.pack_forget()
            for w, side, kw in (narrow if n else wide):
                w.pack(side=side, **kw)
            if n and on_narrow:
                on_narrow()
            elif not n and on_wide:
                on_wide()

        self._add_resize(parent, handler)

    def _wrap_on(self, parent, *labels):
        """Ajuste le wraplength des labels à la largeur réelle du parent."""
        def handler(event):
            w = max(120, event.width - 24)
            for lbl in labels:
                lbl.configure(wraplength=w)

        self._add_resize(parent, handler)

    def _setup_styles(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TNotebook", background=COLORS["white"],
                        borderwidth=0)
        style.configure("TNotebook.Tab", background=COLORS["secondary"],
                        foreground=COLORS["text"], padding=(13, 7),
                        font=(FONT, 10, "bold"))
        style.map("TNotebook.Tab",
                  background=[("selected", COLORS["primary"])],
                  foreground=[("selected", "white")])
        style.configure("Treeview", background=COLORS["white"],
                        fieldbackground=COLORS["white"],
                        foreground=COLORS["text"], font=(FONT, 10),
                        rowheight=27, borderwidth=0)
        style.configure("Treeview.Heading", background=COLORS["secondary"],
                        foreground=COLORS["text"], font=(FONT, 9, "bold"),
                        relief="flat")
        style.map("Treeview",
                  background=[("selected", COLORS["secondary"])],
                  foreground=[("selected", COLORS["primary"])])
        for name in ("Vertical", "Horizontal"):
            style.configure(f"{name}.TScrollbar",
                            background=COLORS["border"],
                            troughcolor="#EEF2F9",
                            bordercolor=COLORS["border"],
                            arrowcolor=COLORS["muted"])

    # ==================== MAIN LAYOUT ====================

    def build_layout(self):
        """Sidebar blanche à gauche + zone de contenu (maquette)."""
        # ---- Sidebar --------------------------------------------------
        self.sidebar = tk.Frame(
            self.root, bg=COLORS["white"], width=250,
            highlightbackground=COLORS["border"], highlightthickness=1
        )
        self.sidebar.pack_propagate(False)

        # marque
        self.brand = tk.Frame(self.sidebar, bg=COLORS["white"])
        Icon(self.brand, "shield", size=32, color=COLORS["primary"],
             bg=COLORS["white"]).pack(side="left", padx=(20, 0), pady=12)
        btxt = tk.Frame(self.brand, bg=COLORS["white"])
        btxt.pack(side="left", padx=(11, 0), pady=12)
        tk.Label(btxt, text=APP_NAME, font=(FONT, 16, "bold"),
                 fg=COLORS["text"], bg=COLORS["white"],
                 anchor="w").pack(fill="x")
        tk.Label(btxt, text="Scanner statique", font=(FONT, 8),
                 fg=COLORS["muted"], bg=COLORS["white"],
                 anchor="w").pack(fill="x")

        # navigation
        self.nav_frame = tk.Frame(self.sidebar, bg=COLORS["white"])
        self.nav_buttons = {}
        self.nav_rows = []
        for page, kind in (("Dashboard", "grid"), ("Scanner", "scan"),
                           ("Historique", "clock"),
                           ("Paramètres", "sliders"), ("À propos", "info")):
            row = NavRow(self.nav_frame, page, kind,
                         lambda p=page: self.show_page(p))
            self.nav_buttons[page] = row
            self.nav_rows.append(row)

        # carte de statut (bas de la sidebar)
        self.status_wrap = tk.Frame(self.sidebar, bg=COLORS["white"])
        self._build_status_card(self.status_wrap)

        # ---- Zone de contenu -----------------------------------------
        self.content = tk.Frame(self.root, bg=COLORS["background"])

        self._layout = None
        self._apply_layout()
        self._add_resize(self.root, self._on_root_configure)

        # raccourcis clavier
        self.root.bind("<Control-o>", lambda e: self.choose_file())
        self.root.bind("<Control-s>", lambda e: self.export_json())

    def _build_status_card(self, parent):
        """Carte « Protection active » du bas de la sidebar."""
        card = Card(parent, r=13, fill=COLORS["soft_green"],
                    outline="#CDEEDD")
        card.pack(fill="x")
        body = card.body
        top = tk.Frame(body, bg=COLORS["soft_green"])
        top.pack(fill="x")
        Pill(top, "ACTIF", "#0E8A57", "#D2F2E2", size=8,
             padx=8).pack(side="right")
        tk.Label(top, text="Protection active", font=(FONT, 10, "bold"),
                 fg="#0E8A57", bg=COLORS["soft_green"],
                 anchor="w").pack(side="left")
        tk.Label(body, text=f"Analyse statique · {NB_RULES} règles",
                 font=(FONT, 9), fg="#3F8F6C",
                 bg=COLORS["soft_green"], anchor="w").pack(fill="x",
                                                           pady=(4, 0))
        tk.Label(body, text="Aucun fichier n'est exécuté.",
                 font=(FONT, 8), fg="#5FA98A",
                 bg=COLORS["soft_green"], anchor="w").pack(fill="x",
                                                           pady=(2, 0))

    # ---- responsive (sidebar ↔ barre supérieure) ----

    def _on_root_configure(self, _event=None):
        self._apply_layout()

    def _apply_layout(self, _event=None):
        w = self.root.winfo_width()
        # Hyprland tuile les fenêtres (~950 px) : la sidebar doit tenir
        # dès 900 px, sinon elle bascule en barre supérieure.
        if w >= 900:
            mode, compact = "side", False
        elif w >= 680:
            mode, compact = "top", False
        else:
            mode, compact = "top", True
        if self._layout == (mode, compact):
            return
        first = self._layout is None
        self._layout = (mode, compact)

        if not first:
            self.sidebar.pack_forget()
            self.content.pack_forget()

        if mode == "side":
            self.sidebar.configure(width=250, height=0)
            self.sidebar.pack(side="left", fill="y")
            for widget in (self.brand, self.nav_frame, self.status_wrap):
                widget.pack_forget()
            self.brand.pack(fill="x")
            self.nav_frame.pack(fill="x", pady=(14, 0))
            for row in self.nav_rows:
                row.pack_forget()
                row.pack(fill="x", padx=11, pady=3)
            self.status_wrap.pack(side="bottom", fill="x",
                                  padx=13, pady=14)
        else:
            self.sidebar.configure(width=0, height=66)
            self.sidebar.pack(side="top", fill="x")
            for widget in (self.brand, self.nav_frame, self.status_wrap):
                widget.pack_forget()
            self.status_wrap.pack_forget()
            self.brand.pack(side="left")
            self.nav_frame.pack(side="right", padx=10, pady=9)
            for row in self.nav_rows:
                row.pack_forget()
                row.pack(side="left", padx=3)

        for row in self.nav_rows:
            row.set_compact(compact)

        # la zone de contenu vient toujours après la sidebar
        self.content.pack(side="left", fill="both", expand=True)

    # ==================== NAVIGATION ====================

    def show_page(self, page):
        self.active_page = page
        for name, row in self.nav_buttons.items():
            row.set_active(name == page)
        for widget in self.content.winfo_children():
            widget.destroy()

        builder = {
            "Dashboard": self.dashboard_page,
            "Scanner": self.scanner_page,
            "Historique": self.history_page,
            "Paramètres": self.settings_page,
            "À propos": self.about_page,
        }[page]
        builder()

    def _ensure_scanner(self):
        """Affiche la page Scanner si les widgets d'analyse n'existent pas.

        Évite le plantage quand un fichier est chargé depuis une autre
        page (le label du fichier a été détruit par show_page).
        """
        lbl = getattr(self, "file_label", None)
        if self.active_page != "Scanner" or lbl is None or not lbl.winfo_exists():
            self.show_page("Scanner")

    # ==================== DASHBOARD ====================

    # ==================== HELPERS DE PAGE ====================

    def _page_head(self, parent, title, subtitle, right=None, gap=24):
        """Titre + sous-titre (qui se replie) de chaque page."""
        head = tk.Frame(parent, bg=COLORS["background"])
        head.pack(fill="x")
        row = tk.Frame(head, bg=COLORS["background"])
        row.pack(fill="x")
        if right is not None:
            right(row)
        left = tk.Frame(row, bg=COLORS["background"])
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text=title, font=(FONT, 21, "bold"),
                 fg=COLORS["text"], bg=COLORS["background"],
                 anchor="w").pack(anchor="w")
        sub = tk.Label(left, text=subtitle, font=(FONT, 10),
                       fg=COLORS["muted"], bg=COLORS["background"],
                       anchor="w", justify="left")
        sub.pack(anchor="w", pady=(4, 0))
        self._add_resize(head,
                         lambda e, s=sub, g=gap:
                         s.configure(wraplength=max(150, e.width - g)))
        return sub

    @staticmethod
    def _kv(parent, key, value, value_color=None):
        """Ligne clé / valeur (cartes du tableau de bord)."""
        bg = parent.cget("bg")
        row = tk.Frame(parent, bg=bg)
        row.pack(fill="x", pady=4)
        tk.Label(row, text=key, font=(FONT, 9), fg=COLORS["muted"],
                 bg=bg, anchor="w", justify="left").pack(side="left")
        tk.Label(row, text=str(value), font=(FONT, 9, "bold"),
                 fg=value_color or COLORS["text"], bg=bg,
                 anchor="e", justify="right").pack(side="right")
        return row

    def _section(self, parent, title, subtitle=None, bg=None):
        """Titre de carte + sous-titre éventuel (qui se replie)."""
        bg = bg or parent.cget("bg")
        tk.Label(parent, text=title, font=(FONT, 13, "bold"),
                 fg=COLORS["text"], bg=bg, anchor="w").pack(fill="x")
        if subtitle:
            sub = tk.Label(parent, text=subtitle, font=(FONT, 9),
                           fg=COLORS["muted"], bg=bg, anchor="w",
                           justify="left")
            sub.pack(fill="x", pady=(3, 0))
            self._add_resize(
                parent,
                lambda e, s=sub: s.configure(
                    wraplength=max(90, e.width - 8)))

    # ==================== DASHBOARD ====================

    def dashboard_page(self):
        wrap = tk.Frame(self.content, bg=COLORS["background"])
        wrap.pack(fill="both", expand=True, padx=26, pady=22)

        self._page_head(
            wrap, "Tableau de bord",
            "Vue d'ensemble de la protection et des analyses récentes",
            right=lambda row: Pill(
                row, datetime.date.today().strftime("%d/%m/%Y"),
                COLORS["muted"], COLORS["white"]).pack(side="right"),
            gap=150)

        grid = tk.Frame(wrap, bg=COLORS["background"])
        grid.pack(fill="both", expand=True, pady=(20, 0))

        c_prot = self._dash_protection(grid)
        c_fam = self._dash_families(grid)
        c_men = self._dash_threats(grid)
        c_st = self._dash_stats(grid)
        c_al = self._dash_alerts(grid)
        cards = (c_prot, c_fam, c_men, c_st, c_al)
        state = {"mode": None}

        def layout(event=None):
            width = event.width if event is not None else grid.winfo_width()
            if width < 620:
                mode = "narrow"
            elif width < 860:
                mode = "medium"
            else:
                mode = "wide"
            if mode == state["mode"]:
                return
            state["mode"] = mode
            for card in cards:
                card.grid_forget()
            for i in range(5):
                grid.columnconfigure(i, weight=0, minsize=0)
                grid.rowconfigure(i, weight=0, minsize=0)

            if mode == "narrow":
                # une seule colonne : tout empilé
                for i in range(5):
                    grid.rowconfigure(i, weight=1 if i == 4 else 0,
                                      minsize=0)
                for i, card in enumerate(cards):
                    card.grid(row=i, column=0, sticky="nsew",
                              pady=(0, 14) if i < 4 else (0, 0))
            elif mode == "medium":
                # protection à gauche, les 4 cartes empilées à droite
                grid.columnconfigure(0, minsize=228, weight=0)
                grid.columnconfigure(1, weight=1, minsize=0)
                for i in range(4):
                    grid.rowconfigure(i, weight=1, minsize=0)
                c_prot.grid(row=0, column=0, rowspan=4, sticky="nsew",
                            padx=(0, 16))
                for i, card in enumerate((c_fam, c_men, c_st, c_al)):
                    card.grid(row=i, column=1, sticky="nsew",
                              pady=(0, 14) if i < 3 else (0, 0))
            else:
                # maquette : protection + 2x2 de cartes
                grid.columnconfigure(0, minsize=236, weight=0)
                grid.columnconfigure(1, weight=3, minsize=0)
                grid.columnconfigure(2, weight=2, minsize=0)
                grid.rowconfigure(0, weight=1, minsize=0)
                grid.rowconfigure(1, weight=1, minsize=0)
                c_prot.grid(row=0, column=0, rowspan=2, sticky="nsew",
                            padx=(0, 16))
                c_fam.grid(row=0, column=1, sticky="nsew",
                           padx=(0, 14), pady=(0, 14))
                c_men.grid(row=0, column=2, sticky="nsew", pady=(0, 14))
                c_st.grid(row=1, column=1, sticky="nsew", padx=(0, 14))
                c_al.grid(row=1, column=2, sticky="nsew")

        self._add_resize(grid, layout)
        layout()

    # ---- cartes du tableau de bord --------------------------------

    def _last_scored(self):
        """Dernière analyse évaluée par le moteur (les binaires n'ont
        pas de score : ils ne doivent pas masquer les menaces vues)."""
        for m in self.history:
            if m.get("score") is not None:
                return m
        return None

    def _dash_protection(self, parent):
        card = Card(parent, r=16)
        b = card.body
        self._section(b, "Statut de protection",
                      "Niveau de risque du dernier rapport évalué")

        donut = Donut(b, size=150, thickness=15, bg=COLORS["white"])
        donut.pack(pady=(16, 0))
        meta = self._last_scored()
        if meta is not None and meta.get("score") is not None:
            prot = max(0, min(100, 100 - meta["score"]))
            donut.set(prot,
                      color=(COLORS["green"] if prot >= 70
                             else COLORS["orange"] if prot >= 40
                             else COLORS["red"]),
                      sub="protection")
        else:
            donut.set(None, sub="aucune analyse")

        Pill(b, "Analyse statique active", "#0E8A57",
             COLORS["soft_green"], size=9).pack(pady=(16, 0))
        tk.Frame(b, height=6, bg=COLORS["white"]).pack()
        self._kv(b, "Fichiers analysés", len(self.history))
        self._kv(b, "Règles actives", NB_RULES)
        self._kv(b, "Dernière analyse",
                 self.current_meta["time"] if self.current_meta else "—")
        self._kv(b, "Exécution des fichiers", "jamais",
                 value_color=COLORS["green"])
        return card

    def _dash_families(self, parent):
        card = Card(parent, r=16)
        b = card.body
        self._section(b, "Famille de fichiers",
                      "Répartition des analyses de la session")

        counts = {"batch": 0, "shell": 0, "paste": 0, "other": 0}
        for m in self.history:
            path = m.get("path")
            if path is None:
                counts["paste"] += 1
                continue
            ext = os.path.splitext(path)[1].lower()
            if ext in (".bat", ".cmd", ".batch"):
                counts["batch"] += 1
            elif ext in (".sh", ".bash"):
                counts["shell"] += 1
            else:
                counts["other"] += 1

        specs = (
            ("batch", "Batch (.bat / .cmd)", COLORS["primary"]),
            ("shell", "Shell (.sh / .bash)", "#7B61FF"),
            ("paste", "Code collé", COLORS["orange"]),
            ("other", "Autres / binaire", COLORS["muted"]),
        )
        top = max(list(counts.values()) + [1])
        for key, label, color in specs:
            row = tk.Frame(b, bg=COLORS["white"])
            row.pack(fill="x", pady=(11, 0))
            head = tk.Frame(row, bg=COLORS["white"])
            head.pack(fill="x")
            tk.Label(head, text=label, font=(FONT, 9),
                     fg=COLORS["text"], bg=COLORS["white"],
                     anchor="w").pack(side="left")
            tk.Label(head, text=str(counts[key]), font=(FONT, 9, "bold"),
                     fg=COLORS["text"],
                     bg=COLORS["white"]).pack(side="right")
            track = tk.Frame(row, bg=COLORS["track"], height=7)
            track.pack(fill="x", pady=(6, 0))
            track.pack_propagate(False)
            if counts[key]:
                bar = tk.Frame(track, bg=color)
                bar.place(relwidth=counts[key] / top, relheight=1)
        return card

    def _dash_threats(self, parent):
        card = Card(parent, r=16)
        b = card.body
        self._section(b, "Menaces détectées",
                      "Répartition par sévérité du dernier rapport évalué")

        meta = self._last_scored()
        report = meta.get("report") if meta else None
        if report is None:
            tk.Label(b, text="Aucune analyse pour l'instant.",
                     font=(FONT, 9), fg=COLORS["muted"],
                     bg=COLORS["white"], anchor="w").pack(
                fill="x", pady=(14, 0))
            return card

        buckets = (
            (5, "Critique", COLORS["red"]),
            (4, "Élevé", COLORS["orange"]),
            (3, "Moyen", "#B8860B"),
            (2, "Faible", COLORS["primary"]),
            (1, "Informationnel", COLORS["muted"]),
        )
        total = len(report.detections)
        if total == 0:
            Pill(b, "Aucune menace détectée", "#0E8A57",
                 COLORS["soft_green"], size=9).pack(pady=(14, 0))
            tk.Label(b, text="Aucune des 25 règles n'a matché ce fichier.",
                     font=(FONT, 9), fg=COLORS["muted"],
                     bg=COLORS["white"], anchor="w").pack(
                fill="x", pady=(8, 0))
            return card

        for sev, label, color in buckets:
            n = sum(1 for d in report.detections if d.severity == sev)
            row = tk.Frame(b, bg=COLORS["white"])
            row.pack(fill="x", pady=(10, 0))
            dot = tk.Frame(row, bg=color, width=9, height=9)
            dot.pack(side="left", padx=(0, 9))
            dot.pack_propagate(False)
            tk.Label(row, text=label, font=(FONT, 9),
                     fg=COLORS["text"], bg=COLORS["white"],
                     anchor="w").pack(side="left")
            tk.Label(row, text=str(n), font=(FONT, 9, "bold"),
                     fg=color if n else COLORS["muted"],
                     bg=COLORS["white"]).pack(side="right")
        return card

    def _dash_stats(self, parent):
        card = Card(parent, r=16)
        b = card.body
        self._section(b, "Statistiques",
                      "Score de risque des dernières analyses")

        canvas = tk.Canvas(b, height=150, bg=COLORS["white"],
                           highlightthickness=0, bd=0)
        canvas.pack(fill="x", pady=(12, 0))
        data = list(reversed(self.history[:6]))

        def draw(_event=None):
            w, h = canvas.winfo_width(), canvas.winfo_height()
            if w < 40 or h < 40:
                return
            canvas.delete("all")
            base = h - 20
            canvas.create_line(10, base, w - 10, base,
                               fill=COLORS["border"], width=1)
            if not data:
                canvas.create_text(w / 2, h / 2 - 6,
                                   text="Aucune analyse",
                                   font=(FONT, 10),
                                   fill=COLORS["muted"])
                canvas.create_text(w / 2, h / 2 + 14,
                                   text="Lancez une analyse pour "
                                        "voir les statistiques.",
                                   font=(FONT, 9),
                                   fill=COLORS["muted"])
                return
            slot = (w - 24) / len(data)
            bar_w = min(40, slot * 0.46)
            for i, m in enumerate(data):
                score = m.get("score")
                val = 0 if score is None else max(0, min(100, score))
                x = 12 + slot * i + slot / 2
                bh = (h - 56) * val / 100.0
                color = score_color(score)
                if bh >= 4:
                    rounded_rect(canvas, x - bar_w / 2, base - bh,
                                 x + bar_w / 2, base, r=5,
                                 fill=color, outline="")
                canvas.create_text(x, base - bh - 10,
                                   text="n/a" if score is None else str(val),
                                   font=(FONT, 8, "bold"),
                                   fill=color if score is not None
                                   else COLORS["muted"])
                canvas.create_text(x, base + 11, text=m["time"][:5],
                                   font=(FONT, 8),
                                   fill=COLORS["muted"])
        self._add_resize(canvas, draw)
        return card

    def _dash_alerts(self, parent):
        card = Card(parent, r=16)
        b = card.body
        self._section(b, "Alertes",
                      "Dernières détections relevées")

        meta = self._last_scored()
        report = meta.get("report") if meta else None
        dets = list(report.detections) if report else []
        if not dets:
            Pill(b, "Tout est propre", "#0E8A57",
                 COLORS["soft_green"], size=9).pack(pady=(14, 0))
            tk.Label(b, text="Aucune alerte sur la dernière analyse.",
                     font=(FONT, 9), fg=COLORS["muted"],
                     bg=COLORS["white"], anchor="w").pack(
                fill="x", pady=(8, 0))
            return card

        for d in dets[:5]:
            row = tk.Frame(b, bg=COLORS["soft"], height=44)
            row.pack(fill="x", pady=(9, 0))
            row.pack_propagate(False)
            inner = tk.Frame(row, bg=COLORS["soft"])
            inner.pack(fill="both", expand=True, padx=11, pady=7)
            # la pastille est packée AVANT le libellé : elle garde ainsi
            # sa largeur même quand le texte est long
            Pill(inner, SEV_NAMES.get(d.severity, "?"),
                 SEV_COLORS.get(d.severity, COLORS["text"]),
                 COLORS["white"], size=8, padx=8).pack(side="right")
            tk.Label(inner, text=f"[{d.rule_id}]  {shorten(d.technique, 30)}",
                     font=(FONT, 9), fg=COLORS["text"],
                     bg=COLORS["soft"], anchor="w").pack(
                side="left", fill="x", expand=True)
        return card

    # ==================== HISTORIQUE ====================

    def history_page(self):
        wrap = tk.Frame(self.content, bg=COLORS["background"])
        wrap.pack(fill="both", expand=True, padx=26, pady=22)

        self._page_head(
            wrap, "Historique",
            "Analyses de la session en cours — double-cliquez sur une "
            "ligne pour rouvrir le rapport.")

        card = Card(wrap, r=16)
        card.pack(fill="both", expand=True, pady=(18, 0))
        b = card.body

        toolbar = tk.Frame(b, bg=COLORS["white"])
        toolbar.pack(fill="x")
        self.history_count = tk.Label(
            toolbar, text="", font=(FONT, 9), fg=COLORS["muted"],
            bg=COLORS["white"])
        self.history_count.pack(side="right")
        self.create_button(toolbar, "Rouvrir la sélection",
                           self._reopen_selected, primary=True).pack(
            side="left")
        self.create_button(toolbar, "Exporter le rapport",
                           self.export_json).pack(side="left", padx=(10, 0))

        if not self.history:
            empty = tk.Frame(b, bg=COLORS["white"])
            empty.pack(fill="both", expand=True, pady=(30, 30))
            Pill(empty, "Aucune analyse", COLORS["muted"], COLORS["soft"],
                 size=9).pack()
            tk.Label(empty,
                     text="Lancez une analyse depuis la page Scanner : "
                          "chaque rapport sera conservé ici.",
                     font=(FONT, 10), fg=COLORS["muted"],
                     bg=COLORS["white"]).pack(pady=(14, 0))
            self.history_count.configure(
                text=f"{len(self.history)} analyse(s)")
            return

        cols = ("name", "type", "score", "verdict", "time")
        self.history_tree = ttk.Treeview(b, columns=cols,
                                         show="headings", height=12,
                                         selectmode="browse")
        heads = {"name": ("Fichier", 260), "type": ("Type", 170),
                 "score": ("Score", 90), "verdict": ("Verdict", 150),
                 "time": ("Date", 165)}
        for col, (label, width) in heads.items():
            self.history_tree.heading(col, text=label)
            self.history_tree.column(col, width=width, anchor="w",
                                     stretch=True)
        vsb = ttk.Scrollbar(b, orient="vertical",
                            command=self.history_tree.yview)
        self.history_tree.configure(yscrollcommand=vsb.set)

        for i, m in enumerate(self.history):
            score = m.get("score")
            self.history_tree.insert(
                "", "end", iid=str(i),
                values=(shorten(m.get("name", "?"), 46),
                        m.get("type", "—"),
                        "n/a" if score is None else f"{score}/100",
                        m.get("verdict", "—"),
                        m.get("time", "—")),
                tags=("bad",) if (score or 0) >= 40 else ("ok",))
        self.history_tree.tag_configure("bad", foreground=COLORS["red"])
        self.history_tree.tag_configure("ok", foreground=COLORS["text"])

        self.history_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.history_tree.bind("<Double-1>",
                               lambda e: self._reopen_selected())
        self.history_count.configure(
            text=f"{len(self.history)} analyse(s)")

    def _reopen_selected(self):
        sel = self.history_tree.selection() if hasattr(self, "history_tree") \
            else ()
        if not sel:
            messagebox.showinfo("Historique",
                                "Sélectionnez d'abord une analyse.")
            return
        self.reopen_history(int(sel[0]))

    # ==================== PARAMÈTRES ====================

    def settings_page(self):
        wrap = tk.Frame(self.content, bg=COLORS["background"])
        wrap.pack(fill="both", expand=True, padx=26, pady=22)

        self._page_head(wrap, "Paramètres",
                        "Préférences de la session et informations sur "
                        "le moteur d'analyse.")

        # ---- préférences ---------------------------------------------
        card = Card(wrap, r=16)
        card.pack(fill="x", pady=(18, 0))
        b = card.body
        self._section(b, "Préférences",
                      "Appliquées immédiatement à la session en cours")

        def switch(parent, var, title, desc):
            row = tk.Frame(parent, bg=COLORS["white"])
            row.pack(fill="x", pady=(14, 0))
            tk.Checkbutton(row, variable=var, bg=COLORS["white"],
                           activebackground=COLORS["white"],
                           selectcolor=COLORS["white"],
                           highlightthickness=0, bd=0,
                           cursor="hand2").pack(side="left")
            txt = tk.Frame(row, bg=COLORS["white"])
            txt.pack(side="left", padx=(12, 0), fill="x", expand=True)
            tk.Label(txt, text=title, font=(FONT, 10, "bold"),
                     fg=COLORS["text"], bg=COLORS["white"],
                     anchor="w").pack(fill="x")
            tk.Label(txt, text=desc, font=(FONT, 9), fg=COLORS["muted"],
                     bg=COLORS["white"], anchor="w").pack(fill="x")

        switch(b, self.auto_scan, "Analyse automatique",
               "Lance l'analyse dès qu'un fichier est sélectionné.")
        switch(b, self.notifications, "Notifications",
               "Affiche une fenêtre de confirmation à la fin de chaque "
               "analyse.")

        # ---- moteur ---------------------------------------------------
        card2 = Card(wrap, r=16)
        card2.pack(fill="x", pady=(14, 0))
        b2 = card2.body
        self._section(b2, "Moteur de détection",
                      "Caractéristiques du scanner statique intégré")
        self._kv(b2, "Règles de signatures", f"{NB_RULES} (Batch + Shell)")
        self._kv(b2, "Types de fichiers", ".bat .cmd .batch .sh .bash")
        self._kv(b2, "Empreinte du fichier", "SHA-256")
        self._kv(b2, "Cartographie", "MITRE ATT&CK")
        self._kv(b2, "Exécution des fichiers", "aucune",
                 value_color=COLORS["green"])

        # ---- formats --------------------------------------------------
        card3 = Card(wrap, r=16)
        card3.pack(fill="x", pady=(14, 0))
        b3 = card3.body
        self._section(b3, "Formats pris en charge",
                      "Les autres fichiers sont analysés de façon "
                      "basique (empreinte + type)")
        row = tk.Frame(b3, bg=COLORS["white"])
        row.pack(fill="x", pady=(14, 0))
        for label in (".bat", ".cmd", ".batch", ".sh", ".bash"):
            Pill(row, label, COLORS["primary"], COLORS["soft_blue"],
                 size=9, padx=10).pack(side="left", padx=(0, 8))

    # ==================== À PROPOS ====================

    def about_page(self):
        wrap = tk.Frame(self.content, bg=COLORS["background"])
        wrap.pack(fill="both", expand=True, padx=26, pady=22)

        self._page_head(wrap, "À propos",
                        "Scanner statique de scripts Batch et Shell.")

        card = Card(wrap, r=16)
        card.pack(fill="x", pady=(18, 0))
        b = card.body
        head = tk.Frame(b, bg=COLORS["white"])
        head.pack(fill="x")
        Icon(head, "shield", size=44, color=COLORS["primary"],
             bg=COLORS["white"]).pack(side="left")
        txt = tk.Frame(head, bg=COLORS["white"])
        txt.pack(side="left", padx=(15, 0))
        tk.Label(txt, text=f"{APP_NAME} v{VERSION}", font=(FONT, 17, "bold"),
                 fg=COLORS["text"], bg=COLORS["white"],
                 anchor="w").pack(fill="x")
        tk.Label(txt, text="Interface de bureau du scanner statique",
                 font=(FONT, 9), fg=COLORS["muted"],
                 bg=COLORS["white"], anchor="w").pack(fill="x")

        sep = tk.Frame(b, bg=COLORS["border"], height=1)
        sep.pack(fill="x", pady=16)
        self._kv(b, "Règles de détection", f"{NB_RULES}")
        self._kv(b, "Rapports", "JSON (exportable)")
        self._kv(b, "Empreinte SHA-256", "oui")
        self._kv(b, "IOC extraits", "IP:port, ports, clés de registre")

        warn = Card(wrap, r=14, fill=COLORS["soft_orange"],
                    outline="#F3DCB8")
        warn.pack(fill="x", pady=(14, 0))
        wb = warn.body
        tk.Label(wb, text="Usage défensif", font=(FONT, 11, "bold"),
                 fg="#9A6512", bg=COLORS["soft_orange"],
                 anchor="w").pack(fill="x")
        note = tk.Label(
            wb, text="SecureShield travaille uniquement par analyse "
                     "statique : les fichiers sélectionnés sont lus, "
                     "jamais exécutés. Un résultat négatif n'exclut pas un "
                     "comportement malveillant à l'exécution.",
            font=(FONT, 9), fg="#9A6512", bg=COLORS["soft_orange"],
            anchor="w", justify="left")
        note.pack(fill="x", pady=(6, 0))
        self._wrap_on(warn, note)

    # ==================== SCANNER ====================

    def scanner_page(self):
        wrap = tk.Frame(self.content, bg=COLORS["background"])
        wrap.pack(fill="both", expand=True, padx=26, pady=22)

        self._page_head(
            wrap, "Analyse de fichier",
            "Sélectionnez un fichier (.bat, .cmd, .batch, .sh, .bash) : "
            "l'analyse est statique, le fichier n'est jamais exécuté.",
            right=lambda row: self.create_button(
                row, "Exporter JSON", self.export_json).pack(side="right"),
            gap=180)

        # ---- carte « fichier sélectionné » --------------------------
        cfile = Card(wrap, r=16)
        cfile.pack(fill="x", pady=(18, 0))
        bf = cfile.body
        top = tk.Frame(bf, bg=COLORS["white"])
        top.pack(fill="x")
        Icon(top, "file", size=30, color=COLORS["primary"],
             bg=COLORS["white"]).pack(side="left")
        names = tk.Frame(top, bg=COLORS["white"])
        names.pack(side="left", padx=(13, 0), fill="x", expand=True)
        self.file_label = tk.Label(
            names, text="Aucun fichier sélectionné", font=(FONT, 12, "bold"),
            fg=COLORS["muted"], bg=COLORS["white"], anchor="w")
        self.file_label.pack(fill="x")
        self.path_label = tk.Label(
            names, text="Parcourez le disque ou collez du code à analyser.",
            font=(FONT, 9), fg=COLORS["muted"], bg=COLORS["white"],
            anchor="w")
        self.path_label.pack(fill="x", pady=(3, 0))

        btns = tk.Frame(bf, bg=COLORS["white"])
        btns.pack(fill="x", pady=(15, 0))
        b_browse = self.create_button(btns, "Parcourir…", self.choose_file,
                                      primary=True)
        b_paste = self.create_button(btns, "Coller du code", self.paste_dialog)
        b_run = self.create_button(btns, "Lancer l'analyse",
                                   lambda: self.run_analysis())
        b_browse.pack(side="left")
        b_paste.pack(side="left", padx=(10, 0))
        b_run.pack(side="left", padx=(10, 0))
        self._resp(
            btns, 620,
            wide=[(b_browse, "left", {}),
                  (b_paste, "left", {"padx": (10, 0)}),
                  (b_run, "left", {"padx": (10, 0)})],
            narrow=[(b_browse, "top", {"fill": "x"}),
                    (b_paste, "top", {"fill": "x", "pady": (8, 0)}),
                    (b_run, "top", {"fill": "x", "pady": (8, 0)})])

        # ---- carte résumé : jauge + verdict + empreinte --------------
        csum = Card(wrap, r=16)
        csum.pack(fill="x", pady=(14, 0))
        bs = csum.body
        row = tk.Frame(bs, bg=COLORS["white"])
        row.pack(fill="x")

        self.gauge = tk.Canvas(row, width=148, height=148,
                               bg=COLORS["white"], highlightthickness=0,
                               bd=0)
        info = tk.Frame(row, bg=COLORS["white"])
        self.verdict_lbl = tk.Label(
            info, text="PRÊT À ANALYSER", font=(FONT, 18, "bold"),
            fg=COLORS["muted"], bg=COLORS["white"], anchor="w")
        self.verdict_lbl.pack(fill="x")
        self.score_lbl = tk.Label(
            info, text="Sélectionnez un fichier puis lancez l'analyse.",
            font=(FONT, 10), fg=COLORS["muted"], bg=COLORS["white"],
            anchor="w", justify="left")
        self.score_lbl.pack(fill="x", pady=(5, 0))
        self.meta_lbl = tk.Label(
            info, text="", font=(FONT, 9), fg=COLORS["muted"],
            bg=COLORS["white"], anchor="w", justify="left")
        self.meta_lbl.pack(fill="x", pady=(7, 0))
        self.sha_lbl = tk.Label(
            info, text="", font=(FONT_MONO, 8), fg=COLORS["text"],
            bg=COLORS["white"], anchor="w", justify="left")
        self.sha_lbl.pack(fill="x", pady=(3, 0))
        self._wrap_on(info, self.sha_lbl, self.meta_lbl, self.score_lbl)

        self.gauge.pack(side="left", padx=(0, 20))
        info.pack(side="left", fill="both", expand=True)
        self._resp(
            row, 640,
            wide=[(self.gauge, "left", {"padx": (0, 20)}),
                  (info, "left", {"fill": "both", "expand": True})],
            narrow=[(self.gauge, "top", {}),
                    (info, "top", {"fill": "x"})])

        # ---- onglets : détections / code / IOC ----------------------
        nb = ttk.Notebook(wrap)
        nb.pack(fill="both", expand=True, pady=(14, 0))

        tab_det = tk.Frame(nb, bg=COLORS["white"])
        tab_code = tk.Frame(nb, bg=COLORS["white"])
        tab_ioc = tk.Frame(nb, bg=COLORS["white"])
        nb.add(tab_det, text="  Détections  ")
        nb.add(tab_code, text="  Code source  ")
        nb.add(tab_ioc, text="  Indicateurs (IOC)  ")

        # onglet détections : table + détail de la règle sélectionnée
        cols = ("rule", "sev", "technique", "mitre", "location")
        self.tree = ttk.Treeview(tab_det, columns=cols, show="headings",
                                 height=8, selectmode="browse")
        heads = {"rule": ("Règle", 70), "sev": ("Sévérité", 95),
                 "technique": ("Technique", 230), "mitre": ("MITRE", 130),
                 "location": ("Emplacement", 190)}
        for col, (label, width) in heads.items():
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor="w", stretch=True)
        for sev, color in SEV_COLORS.items():
            self.tree.tag_configure(f"sev{sev}", foreground=color)
        vsb = ttk.Scrollbar(tab_det, orient="vertical",
                            command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.detail = self._make_readonly(tab_det, size=9)

        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="left", fill="y")
        self.detail.pack(side="left", fill="both", expand=True,
                         padx=(12, 0))
        self._resp(
            tab_det, 900,
            wide=[(self.tree, "left", {"fill": "both", "expand": True}),
                  (vsb, "left", {"fill": "y"}),
                  (self.detail, "left", {"fill": "both", "expand": True,
                                         "padx": (12, 0)})],
            narrow=[(self.tree, "top", {"fill": "x"}),
                    (vsb, "top", {"fill": "x"}),
                    (self.detail, "top", {"fill": "both", "expand": True,
                                          "pady": (10, 0)})])

        # onglet code source (lecture seule, mise en évidence par règle)
        self.code = self._make_readonly(tab_code, font=FONT_MONO,
                                        size=10, wrap="none")
        self.code.configure(width=90)
        self.code.pack(fill="both", expand=True, padx=10, pady=10)

        # onglet IOC
        self.ioc_txt = self._make_readonly(tab_ioc, size=10)
        self.ioc_txt.configure(width=70)
        self.ioc_txt.pack(fill="both", expand=True, padx=10, pady=10)

        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        # restaure l'état d'une analyse précédente
        if self.current_meta is not None:
            self.render_result()
        elif self.current_file:
            self.file_label.configure(text=os.path.basename(self.current_file),
                                      fg=COLORS["primary"])
            self.path_label.configure(text=self.current_file)

    @staticmethod
    def _make_readonly(parent, font=FONT, size=10, wrap="word"):
        widget = ScrolledText(
            parent, wrap=wrap, bg="#F8FAFE", fg=COLORS["text"],
            insertbackground=COLORS["text"],
            selectbackground=COLORS["secondary"],
            font=(font, size), relief="flat", bd=0, padx=12, pady=10,
            state="disabled", highlightthickness=1,
            highlightbackground=COLORS["border"]
        )
        widget.pack(fill="both", expand=True, padx=6, pady=6)
        return widget

    @staticmethod
    def _set_readonly(widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    # ---- sélection / collage --------------------------------------

    def choose_file(self):
        path = filedialog.askopenfilename(
            title="Sélectionner un fichier",
            filetypes=[
                ("Scripts Batch / CMD", "*.bat *.cmd *.batch"),
                ("Scripts Shell", "*.sh *.bash"),
                ("Autres scripts", "*.vbs *.ps1 *.js *.py"),
                ("Tous les fichiers", "*.*"),
            ])
        if path:
            self.load_path(path, analyze=self.auto_scan.get())

    def load_path(self, path: str, analyze: bool = False):
        self._ensure_scanner()
        self.current_file = path
        self.file_label.configure(text=os.path.basename(path),
                                  fg=COLORS["primary"])
        path_label = getattr(self, "path_label", None)
        if path_label is not None and path_label.winfo_exists():
            path_label.configure(text=path)
        if analyze:
            self.run_analysis()
        else:
            self.verdict_lbl.configure(text="PRÊT À ANALYSER",
                                       fg=COLORS["muted"])
            self.score_lbl.configure(
                text="Cliquez sur « Lancer l'analyse ».")
            self.meta_lbl.configure(text=path)
            self.sha_lbl.configure(text="")

    def paste_dialog(self):
        dlg = tk.Toplevel(self.root)
        dlg.title("Coller du code à analyser")
        dlg.geometry("760x520")
        dlg.configure(bg=COLORS["background"])
        dlg.transient(self.root)

        self.create_label(
            dlg, "Collez ici le script Batch / CMD / Shell à analyser :",
            11, COLORS["text"], bg=COLORS["background"]
        ).pack(anchor="w", padx=16, pady=(16, 8))

        txt = ScrolledText(
            dlg, wrap="none", bg="#F8FAFE", fg=COLORS["text"],
            insertbackground=COLORS["text"],
            font=(FONT_MONO, 11), relief="flat", padx=12, pady=10,
            highlightthickness=1, highlightbackground=COLORS["border"])
        txt.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        btns = tk.Frame(dlg, bg=COLORS["background"])
        btns.pack(fill="x", padx=16, pady=(0, 16))

        def validate():
            code = txt.get("1.0", "end-1c")
            if not code.strip():
                messagebox.showwarning("Vide", "Le code collé est vide.",
                                       parent=dlg)
                return
            dlg.destroy()
            self._ensure_scanner()
            self.file_label.configure(text="(code collé)",
                                      fg=COLORS["primary"])
            path_label = getattr(self, "path_label", None)
            if path_label is not None and path_label.winfo_exists():
                path_label.configure(text="Code collé dans le presse-papier")
            self.run_analysis(paste=code)

        self.create_button(btns, "Annuler", dlg.destroy
                           ).pack(side="right", padx=(8, 0))
        self.create_button(btns, "Analyser ▶", validate,
                           primary=True).pack(side="right")
        txt.focus_set()

    # ---- analyse ---------------------------------------------------

    def run_analysis(self, paste: str | None = None):
        try:
            if paste is not None:
                meta = self._analyze_paste(paste)
            else:
                if not self.current_file:
                    messagebox.showwarning(
                        "Attention", "Veuillez sélectionner un fichier.")
                    return
                if not os.path.isfile(self.current_file):
                    messagebox.showerror("Erreur",
                                         "Fichier introuvable.")
                    return
                meta = self._analyze_path(self.current_file)
        except Exception as error:                      # noqa: BLE001
            messagebox.showerror("Erreur d'analyse", str(error))
            return

        self.current_meta = meta
        self.current_report = meta["report"]
        self.current_code = meta["code"]
        self.history.insert(0, meta)

        if self.active_page == "Scanner":
            self.render_result()

        if self.notifications.get():
            score = (f"score {meta['score']}/100"
                     if meta["score"] is not None else "analyse basique")
            messagebox.showinfo(
                "Analyse terminée",
                f"{meta['name']}\nVerdict : {meta['verdict']} ({score})")

    @staticmethod
    def _base_meta(name, path, size, ftype, sha, report, code, indicators):
        if report is not None:
            verdict, score = report.verdict, report.score
        else:
            verdict = "Suspect" if indicators else "Non concluant"
            score = None
        return {
            "name": name,
            "path": path,
            "size": size,
            "type": ftype,
            "sha256": sha,
            "time": datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            "verdict": verdict,
            "score": score,
            "suspicious": (score >= 40) if score is not None
            else verdict == "Suspect",
            "indicators": indicators,
            "report": report,
            "code": code,
        }

    def _analyze_path(self, path: str) -> dict:
        size = os.path.getsize(path)
        sha = sha256_file(path)
        ftype = identify_file(path)
        ext = os.path.splitext(path)[1].lower()
        indicators = basic_indicators(ext, ftype)
        text_ok = is_text_file(path)

        code = None
        report = None
        if text_ok:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                code = fh.read()
            report = BatchStaticScanner(path).scan()
        else:
            code = "— fichier binaire : affichage du code non applicable —"

        return self._base_meta(os.path.basename(path), path, size, ftype,
                               sha, report, code, indicators)

    def _analyze_paste(self, text: str) -> dict:
        raw = text.encode("utf-8", errors="replace")
        sha = hashlib.sha256(raw).hexdigest()
        report = scan_text(text, "(code collé)")
        return self._base_meta("(code collé)", None, len(raw),
                               "Code collé (texte)", sha, report, text, [])

    # ---- rendu du résultat ----------------------------------------

    def render_result(self):
        meta = self.current_meta
        if meta is None or self.active_page != "Scanner":
            return

        # le nom du fichier affiché suit toujours le rapport courant
        lbl = getattr(self, "file_label", None)
        if lbl is not None and lbl.winfo_exists():
            lbl.configure(text=meta["name"], fg=COLORS["primary"])
        path_label = getattr(self, "path_label", None)
        if path_label is not None and path_label.winfo_exists():
            path_label.configure(
                text=meta.get("path") or "Code collé dans le presse-papier")

        verdict, score = meta["verdict"], meta["score"]
        self.verdict_lbl.configure(text=verdict,
                                   fg=verdict_color(verdict))
        self._draw_gauge(score)

        if score is not None:
            n = len(meta["report"].detections)
            self.score_lbl.configure(
                text=f"Score {score}/100 · {n} détection(s) · "
                     f"{NB_RULES} règles")
        else:
            self.score_lbl.configure(
                text="Analyse basique (moteur de règles réservé aux "
                     "scripts texte).")
        self.meta_lbl.configure(
            text=f"{meta['type']} · {meta['size']:,} octets · "
                 f"{meta['time']} · {meta['path'] or 'code collé'}")
        self.sha_lbl.configure(text=f"SHA-256 : {meta['sha256']}")

        # ---- table des détections ----------------------------------
        self.tree.delete(*self.tree.get_children())
        report = meta["report"]
        if report:
            for i, d in enumerate(report.detections):
                self.tree.insert(
                    "", "end", iid=str(i),
                    values=(d.rule_id, SEV_NAMES.get(d.severity, "?"),
                            d.technique, d.mitre, d.location),
                    tags=(f"sev{d.severity}",))
            if report.detections:
                self.tree.selection_set("0")
                self.tree.focus("0")

        # ---- détail / IOC / code -----------------------------------
        self._show_detail(None)

        if report and (report.iocs.get("ip_port")
                       or report.iocs.get("registry_keys")):
            lines = []
            for ip in report.iocs.get("ip_port", []):
                lines.append(f"C2 potentiel (IP:port)  : {ip}")
            for rk in report.iocs.get("registry_keys", []):
                lines.append(f"Clé de registre        : {rk}")
            if report.iocs.get("ports"):
                lines.append(f"Ports observés         : "
                             f"{', '.join(report.iocs['ports'])}")
            self._set_readonly(self.ioc_txt, "\n".join(lines))
        else:
            self._set_readonly(
                self.ioc_txt,
                "Aucun indicateur de compromission extrait "
                "(IP:port, clés de registre).")

        self._set_readonly(self.code, meta["code"] or "")
        for sev in SEV_TINTS:
            self.code.tag_remove(f"sev{sev}", "1.0", "end")
        self.code.tag_remove("focus", "1.0", "end")
        if report:
            for d in report.detections:
                if d.line_no:
                    self.code.tag_add(f"sev{d.severity}",
                                      f"{d.line_no}.0", f"{d.line_no}.end")

    def _draw_gauge(self, score: int | None):
        c = self.gauge
        c.delete("all")
        box = (10, 10, 140, 140)
        cx, cy, r = 75, 75, 55
        color = score_color(score)

        c.create_arc(*box, start=180, extent=-180, style="arc",
                     outline=COLORS["border"], width=9)
        # NB : sous Tk, extent positif part vers le BAS depuis 180° —
        # il faut un extent négatif pour le demi-cercle supérieur.
        if score:
            c.create_arc(*box, start=180,
                         extent=-180 * max(0, min(100, score)) / 100.0,
                         style="arc", outline=color, width=9)
        if score is not None:
            import math
            theta = math.radians(180 + 180 * max(0, min(100, score)) / 100.0)
            x = cx + (r - 14) * math.cos(theta)
            y = cy + (r - 14) * math.sin(theta)
            c.create_line(cx, cy, x, y, fill=color, width=3,
                          arrow=tk.LAST, arrowshape=(8, 10, 4))
            c.create_oval(cx - 5, cy - 5, cx + 5, cy + 5,
                          fill=color, outline=color)
        c.create_text(cx, cy - 20, text="—" if score is None else str(score),
                      fill=color if score is not None else COLORS["muted"],
                      font=(FONT, 24, "bold"))
        c.create_text(cx, cy + 12, text="/100" if score is not None else "",
                      fill=COLORS["muted"], font=(FONT, 9))

    # ---- interaction ----------------------------------------------

    def on_select(self, _event=None):
        sel = self.tree.selection()
        if not sel or self.current_report is None:
            return
        idx = int(sel[0])
        dets = self.current_report.detections
        if 0 <= idx < len(dets):
            self._show_detail(dets[idx])
            d = dets[idx]
            if d.line_no:
                self.code.tag_remove("focus", "1.0", "end")
                self.code.tag_add("focus", f"{d.line_no}.0",
                                  f"{d.line_no}.end")
                self.code.see(f"{d.line_no}.0")

    def _show_detail(self, d):
        meta = self.current_meta
        if meta is None:
            return
        head = (f"Verdict : {meta['verdict']}"
                + (f"  ·  score {meta['score']}/100"
                   if meta["score"] is not None else "")
                + f"\nFichier : {meta['name']}  ·  {meta['type']}\n")
        if meta["indicators"]:
            head += "\nIndicateurs basiques :\n" + "\n".join(
                f"  ⚠ {i}" for i in meta["indicators"]) + "\n"
        if d is None:
            if meta["report"] and meta["report"].detections:
                head += ("\nSélectionnez une détection dans l'onglet "
                         "« Détections » pour voir sa description "
                         "complète et la preuve.")
            else:
                head += ("\nAucune détection : le script ne correspond "
                         "à aucune des 25 règles de signature.\n"
                         "Rappel : une analyse statique négative n'exclut "
                         "pas un comportement malveillant à "
                         "l'exécution.")
            self._set_readonly(self.detail, head)
            return
        color = SEV_COLORS.get(d.severity, COLORS["text"])
        body = (f"{head}\n"
                f"[{d.rule_id}]  {SEV_NAMES.get(d.severity, '?')} "
                f"(sévérité {d.severity}/5) — {d.technique}\n"
                f"MITRE ATT&CK : {d.mitre}\n"
                f"Emplacement  : {d.location}\n\n"
                f"Description :\n{d.description}\n\n"
                f"Preuve détectée :\n{d.evidence}")
        self._set_readonly(self.detail, body)
        # teinte le titre de la règle
        self.detail.tag_configure("rule", foreground=color,
                                  font=(FONT, 11, "bold"))
        start = head.find(f"[{d.rule_id}]")
        if start >= 0:
            self.detail.tag_add("rule", f"1.0 + {start} chars",
                                f"1.0 + {start + 12} chars")

    # ---- export ----------------------------------------------------

    def export_json(self):
        if self.current_report is None:
            if self.active_page != "Scanner":
                messagebox.showinfo("Exporter",
                                    "Aucun rapport à exporter.")
            return
        path = filedialog.asksaveasfilename(
            title="Exporter le rapport JSON",
            defaultextension=".json",
            initialfile="rapport_scan.json",
            filetypes=[("JSON", "*.json")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(render_json(self.current_report))
        except OSError as exc:
            messagebox.showerror("Erreur d'export", str(exc))
            return
        messagebox.showinfo("Export", f"Rapport JSON enregistré :\n{path}")

    # ==================== HISTORIQUE ====================


    def reopen_history(self, index: int):
        """Restaure le rapport sélectionné dans l'historique (sans rescanner)."""
        if not 0 <= index < len(self.history):
            return
        item = self.history[index]
        self.current_file = item.get("path")
        self.current_code = item.get("code")
        self.current_report = item.get("report")
        self.current_meta = item
        self.show_page("Scanner")
        self.file_label.configure(text=item["name"],
                                  fg=COLORS["primary"])
        path_label = getattr(self, "path_label", None)
        if path_label is not None and path_label.winfo_exists():
            path_label.configure(
                text=item.get("path") or "Code collé dans le presse-papier")


# ==================== MAIN ====================

def main() -> int:
    root = tk.Tk()
    app = SecureShield(root)
    if len(sys.argv) > 1:
        path = sys.argv[1]
        if os.path.isfile(path):
            app.show_page("Scanner")
            app.load_path(path, analyze=True)
        else:
            messagebox.showerror("Erreur", f"Fichier introuvable : {path}")
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
