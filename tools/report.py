"""Generation du rapport PDF — outil MCP n.9.

Chaque page porte la mention TLP en en-tete ET en pied : un rapport
imprime puis photocopie doit rester lisible quant a ses conditions de
diffusion. Un rapport TLP:AMBER ou TLP:RED porte en outre un avertissement
explicite de non-rediffusion.

Contenu : resume executif, tableau des indicateurs, decomposition du
score (REQ-S-08), rattachement MITRE ATT&CK avec sa justification, et
mentions d'attribution des sources.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape as _x

import config
from core.models import Analysis
from core.tlp import TLPLevel, marking_for_report
from tools import correlator

log = logging.getLogger("threat_intel.report")

_TLP_COLOR = {
    TLPLevel.CLEAR: (0.42, 0.48, 0.48),
    TLPLevel.GREEN: (0.05, 0.64, 0.05),
    TLPLevel.AMBER: (0.98, 0.70, 0.10),
    TLPLevel.RED: (0.82, 0.23, 0.23),
}
_BAND_COLOR = {
    "benin": (0.05, 0.64, 0.05),
    "suspect_faible": (0.16, 0.47, 0.84),
    "suspect": (0.98, 0.70, 0.10),
    "probablement_malveillant": (0.93, 0.51, 0.35),
    "malveillant_confirme": (0.82, 0.23, 0.23),
    "indetermine": (0.5, 0.5, 0.5),
}

ATTRIBUTIONS = [
    "abuse.ch (Feodo Tracker, URLhaus, MalwareBazaar, ThreatFox) — usage non "
    "commercial, attribution requise.",
    "VirusTotal — usage non commercial, redistribution des donnees interdite.",
    "AbuseIPDB — attribution requise.",
    "MITRE ATT&CK(r) — MITRE Corporation, licence libre avec attribution.",
    "Shodan, GreyNoise, AlienVault OTX, Spamhaus, CISA KEV, MaxMind GeoLite2.",
]


class _Canvas:
    """Enveloppe reportlab : marquage TLP et pagination sur chaque page."""

    def __init__(self, tlp: TLPLevel):
        self.tlp = tlp
        self.marking = marking_for_report(tlp)

    def __call__(self, canvas, doc):
        from reportlab.lib.units import mm

        width, height = doc.pagesize
        r, g, b = _TLP_COLOR[self.tlp]

        canvas.saveState()
        # Bandeau haut
        canvas.setFillColorRGB(r, g, b)
        canvas.rect(0, height - 12 * mm, width, 12 * mm, stroke=0, fill=1)
        canvas.setFillColorRGB(1, 1, 1)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(15 * mm, height - 8 * mm, self.marking.upper())

        # Bandeau bas
        canvas.setFillColorRGB(r, g, b)
        canvas.rect(0, 0, width, 10 * mm, stroke=0, fill=1)
        canvas.setFillColorRGB(1, 1, 1)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(15 * mm, 3.5 * mm, self.marking.upper())
        canvas.drawRightString(width - 15 * mm, 3.5 * mm, f"Page {doc.page}")
        canvas.restoreState()


def generate(analyses: list[Analysis], *, out_path: str | Path | None = None,
             title: str = "Rapport d'investigation Threat Intelligence",
             analyst: str = "") -> Path:
    """Produit le PDF. Leve ImportError si reportlab n'est pas installe."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            BaseDocTemplate, Frame, Image, PageTemplate, Paragraph, Spacer,
            Table, TableStyle,
        )
    except ImportError as exc:
        raise ImportError(
            "reportlab n'est pas installe. Installer avec : pip install reportlab"
        ) from exc

    if not analyses:
        raise ValueError("Aucune analyse a inclure dans le rapport.")

    # Le rapport herite du niveau TLP le plus restrictif du lot.
    tlp = TLPLevel.strictest(*(a.ioc.tlp for a in analyses))

    out = Path(out_path) if out_path else (
        config.REPORTS_DIR /
        f"rapport_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    )
    out.parent.mkdir(parents=True, exist_ok=True)

    doc = BaseDocTemplate(
        str(out), pagesize=A4,
        leftMargin=15 * mm, rightMargin=15 * mm,
        topMargin=18 * mm, bottomMargin=16 * mm,
        title=title, author="mcp-threat-intel",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height,
                  id="body")
    doc.addPageTemplates([
        PageTemplate(id="std", frames=[frame], onPage=_Canvas(tlp))
    ])

    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, spaceAfter=8,
                        textColor=colors.HexColor("#0d2b2b"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12, spaceBefore=12,
                        spaceAfter=6, textColor=colors.HexColor("#0d5c63"))
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9,
                          leading=12.5, alignment=TA_LEFT)
    mono = ParagraphStyle("mono", parent=body, fontName="Courier", fontSize=7.5,
                          leading=9.5)

    story: list = []
    ordered = sorted(analyses, key=lambda a: -a.score)

    # ---- Page de garde / resume executif ----------------------------
    # Reportlab interprete le texte d'un Paragraph comme du balisage (<b>,
    # <img src=...>). Titre, analyste et indicateurs viennent de l'exterieur :
    # un « & » ou un « < » dans une URL faisait echouer TOUT le rapport, et
    # une balise <img> faisait ouvrir au generateur un fichier local ou une
    # adresse distante. Tout texte non fiable est echappe avant d'entrer ici.
    entete = Paragraph(
        f"Genere le {datetime.now(timezone.utc).strftime('%d/%m/%Y a %H:%M UTC')}"
        + (f" — analyste : {_x(analyst)}" if analyst else ""), body)

    # Le logo est un ornement : son absence ne doit pas priver l'analyste
    # de son rapport. On retombe alors sur le titre seul.
    logo = None
    if config.LOGO_PATH.exists():
        try:
            from reportlab.lib.utils import ImageReader
            largeur = 20 * mm
            l_px, h_px = ImageReader(str(config.LOGO_PATH)).getSize()
            logo = Image(str(config.LOGO_PATH), width=largeur,
                         height=largeur * h_px / l_px, mask="auto")
        except Exception:  # pragma: no cover - depend du support PNG installe
            log.warning("Logo illisible, rapport genere sans marque.")
            logo = None

    if logo is not None:
        marque = Table([[logo, [Paragraph(_x(title), h1), entete]]],
                       colWidths=[24 * mm, doc.width - 24 * mm])
        marque.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (0, 0), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ]))
        story.append(marque)
    else:
        story.append(Paragraph(_x(title), h1))
        story.append(entete)
    story.append(Spacer(1, 6 * mm))

    story.append(Paragraph("Resume executif", h2))
    counts: dict[str, int] = {}
    for a in ordered:
        counts[a.band] = counts.get(a.band, 0) + 1
    critical = [a for a in ordered if a.score >= 60]

    summary = (
        f"{len(ordered)} indicateur(s) analyse(s). "
        f"{len(critical)} necessite(nt) une action immediate ou une validation "
        f"analyste. Repartition : "
        + ", ".join(f"{k.replace('_', ' ')} : {v}" for k, v in counts.items())
        + "."
    )
    story.append(Paragraph(summary, body))

    degraded = [a for a in ordered if a.degraded]
    if degraded:
        story.append(Spacer(1, 3 * mm))
        story.append(Paragraph(
            f"<b>Avertissement :</b> {len(degraded)} analyse(s) ont ete produites "
            "en mode degrade, a partir de donnees locales potentiellement "
            "obsoletes. Ces verdicts ne doivent pas fonder une decision de "
            "blocage sans revalidation.", body))

    if tlp.restricted:
        story.append(Spacer(1, 3 * mm))
        story.append(Paragraph(
            f"<b>{tlp.value} — NE PAS REDIFFUSER.</b> Certaines sources externes "
            "n'ont volontairement pas ete consultees afin de ne pas divulguer "
            "les indicateurs concernes.", body))

    # ---- Tableau de synthese ----------------------------------------
    story.append(Paragraph("Indicateurs analyses", h2))
    rows = [["Indicateur", "Type", "Score", "Classement", "Conf.", "Sources"]]
    for a in ordered:
        # La colonne mesure 68 mm : en Courier 7,5 pt (1,59 mm par caractere),
        # 39 caracteres au plus y tiennent, marges comprises. Au-dela, une
        # empreinte complete debordait sur la colonne voisine.
        value = a.ioc.value if len(a.ioc.value) <= 38 else a.ioc.value[:35] + "..."
        rows.append([
            value, a.ioc.type.value, f"{a.score:.0f}",
            a.band.replace("_", " "), f"{a.confidence:.0%}",
            f"{len(a.responding)}/{len(a.results)}",
        ])

    table = Table(rows, colWidths=[68 * mm, 16 * mm, 14 * mm, 38 * mm,
                                   14 * mm, 18 * mm], repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d5c63")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("FONTNAME", (0, 1), (0, -1), "Courier"),
        ("ALIGN", (2, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8d4d4")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#f2f6f6")]),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    for i, a in enumerate(ordered, start=1):
        r, g, b = _BAND_COLOR.get(a.band, (0.5, 0.5, 0.5))
        style.append(("TEXTCOLOR", (3, i), (3, i), colors.Color(r, g, b)))
        style.append(("FONTNAME", (3, i), (3, i), "Helvetica-Bold"))
    table.setStyle(TableStyle(style))
    story.append(table)

    # ---- Detail par indicateur --------------------------------------
    for a in ordered[:40]:
        story.append(Paragraph(f"Detail — {_x(a.ioc.value)}", h2))

        detail = [["Source", "Niveau", "Statut", "Score", "Poids"]]
        for r in sorted(a.results, key=lambda x: (not x.responded, -x.score)):
            detail.append([
                r.source, r.level.name.lower(), r.status,
                f"{r.score:.2f}" if r.responded else "-", str(r.weight),
            ])
        dt = Table(detail, colWidths=[44 * mm, 28 * mm, 28 * mm, 20 * mm, 18 * mm],
                   repeatRows=1)
        dt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2ecec")),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c8d4d4")),
            ("ALIGN", (3, 0), (-1, -1), "CENTER"),
        ]))
        story.append(dt)
        story.append(Spacer(1, 2 * mm))

        # Decomposition du calcul — REQ-S-08
        story.append(Paragraph(
            "<b>Decomposition du score</b> (calcul deterministe, hors modele "
            "de langage) :", body))
        story.append(Paragraph(
            correlator.explain(a).replace("&", "&amp;")
            .replace("<", "&lt;").replace(">", "&gt;")
            .replace("\n", "<br/>"), mono))

        # Couverture temporelle — une confiance abaissee doit etre
        # explicable. Sans cette mention, le lecteur du rapport verrait un
        # chiffre plus bas sans savoir pourquoi, et pourrait conclure a
        # une faiblesse du verdict la ou il ne s'agit que d'une lacune de
        # datation.
        if getattr(a, "undated_sources", None):
            story.append(Spacer(1, 2 * mm))
            noms = _x(", ".join(a.undated_sources))
            story.append(Paragraph(
                "<b>Fraicheur inconnue</b> — "
                f"{len(a.undated_sources)} source(s) ne datent pas leur "
                f"reponse : {noms}. Elles sont traitees comme actuelles faute "
                "de mieux. Le score n'en depend pas : ne pas connaitre la date "
                "d'une observation ne la rend pas fausse. La confiance, elle, "
                f"en tient compte ({a.temporal_coverage:.0%} du poids est date).",
                body))

        if a.mitre_techniques:
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph("<b>Rattachement MITRE ATT&amp;CK</b>", body))
            for t in a.mitre_techniques[:12]:
                line = (f"{_x(t['id'])} — {_x(t['name'])}"
                        + (f" [{_x(t['tactic'])}]" if t.get("tactic") else "")
                        + f"<br/><i>priorite {t['priority']} : {_x(t['basis'])} "
                        f"(source : {_x(', '.join(t['sources']) or 'n/c')})</i>")
                if t.get("mitigations"):
                    line += ("<br/>Mitigations : "
                             + _x(", ".join(t["mitigations"][:3])))
                story.append(Paragraph(line, body))

        if a.degraded and a.degraded_notice:
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph(
                _x(a.degraded_notice).replace("\n", "<br/>"), mono))

    # ---- Mentions ----------------------------------------------------
    story.append(Paragraph("Sources et attributions", h2))
    for line in ATTRIBUTIONS:
        story.append(Paragraph("• " + line, body))
    story.append(Spacer(1, 3 * mm))
    # Ce que le pied de page affirme doit etre vrai de CE rapport. L'ancienne
    # phrase — « seules les empreintes ont quitte le poste » — etait fausse
    # des qu'une adresse, un domaine ou une URL figurait dans l'analyse : ces
    # indicateurs sont, eux aussi, soumis aux sources.
    restreints = [a for a in analyses if a.ioc.tlp.restricted]
    sortie = (
        "Aucun contenu de fichier n'a ete transmis a un tiers (REQ-S-01) : "
        "seuls les indicateurs analyses (empreintes, adresses, noms de domaine, "
        "URL) ont pu etre soumis aux sources externes consultees, selon le "
        "niveau TLP de chacun."
    )
    if restreints:
        sortie += (f" {len(restreints)} indicateur(s) classifie(s) TLP:AMBER ou "
                   "TLP:RED n'ont ete soumis a aucune source externe.")
    story.append(Paragraph(
        sortie + " Les scores sont calcules par une fonction deterministe et "
        "reproductible, hors de tout modele de langage (REQ-S-08).", body))

    doc.build(story)
    log.info("Rapport genere : %s", out)
    return out
