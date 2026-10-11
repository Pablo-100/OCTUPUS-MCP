"""Rapport journalier — ce qui a ete analyse aujourd'hui.

Different du rapport d'investigation
------------------------------------
tools/report.py rend compte d'une INVESTIGATION : quelques indicateurs,
chacun disseque, avec la decomposition de son score. Ce rapport-ci rend
compte d'une JOURNEE : combien d'indicateurs, de quels types, comment ils
se repartissent, et lesquels meritent qu'on y revienne.

Un responsable veut la vue d'ensemble ; un analyste veut le detail. Les
melanger produirait un document qui ne sert ni l'un ni l'autre.

Marquage TLP
------------
Le niveau retenu pour la page est le PLUS RESTRICTIF de la journee : un
rapport contenant un seul indicateur TLP:AMBER est un document TLP:AMBER.
Le marquer CLEAR parce que la majorite l'est serait une faute de
classification.
"""
from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape as _x

import config

log = logging.getLogger("threat_intel.report_journal")

ORDRE_TLP = ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:RED"]

LIBELLE_BANDE = {
    "benin": "Benin",
    "suspect_faible": "Suspicion faible",
    "suspect": "Suspect",
    "probablement_malveillant": "Probablement malveillant",
    "malveillant_confirme": "Malveillant confirme",
    "indetermine": "Indetermine",
}

COULEUR_BANDE = {
    "benin": "#00a86b",
    "suspect_faible": "#0088aa",
    "suspect": "#c98a00",
    "probablement_malveillant": "#d2691e",
    "malveillant_confirme": "#c0392b",
    "indetermine": "#6b7a8f",
}


def _tlp_du_jour(entrees: list[dict]) -> str:
    """Le plus restrictif l'emporte — une classification ne se dilue pas."""
    pire = 0
    for e in entrees:
        try:
            pire = max(pire, ORDRE_TLP.index(e.get("tlp", "TLP:CLEAR")))
        except ValueError:
            continue
    return ORDRE_TLP[pire]


def generer(bilan: dict, *, out_path: str | Path | None = None) -> Path:
    """Produit le PDF du jour. Leve ImportError si reportlab manque."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
            TableStyle,
        )
    except ImportError as exc:
        raise ImportError(
            "reportlab n'est pas installe. Installer avec : pip install reportlab"
        ) from exc

    entrees = bilan.get("entries") or []
    jour = bilan.get("date", "")
    tlp = _tlp_du_jour(entrees)

    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    chemin = Path(out_path) if out_path else (
        config.REPORTS_DIR / f"journal_{jour}.pdf")

    styles = getSampleStyleSheet()
    titre = ParagraphStyle("TitreJour", parent=styles["Title"],
                           fontSize=20, spaceAfter=2 * mm)
    sous = ParagraphStyle("SousTitre", parent=styles["Normal"],
                          fontSize=10, textColor=colors.HexColor("#5a6a7d"))
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=12,
                        spaceBefore=6 * mm, spaceAfter=2 * mm,
                        textColor=colors.HexColor("#123"))
    corps = ParagraphStyle("Corps", parent=styles["Normal"], fontSize=9,
                           leading=13)
    petit = ParagraphStyle("Petit", parent=styles["Normal"], fontSize=7.5,
                           leading=10, textColor=colors.HexColor("#5a6a7d"))

    def _marquage(canvas, doc):
        """Marquage TLP sur chaque page — en-tete et pied (REQ-S-03)."""
        canvas.saveState()
        canvas.setFont("Helvetica-Bold", 9)
        canvas.setFillColor(colors.HexColor({
            "TLP:CLEAR": "#444444", "TLP:GREEN": "#1a8f3c",
            "TLP:AMBER": "#b8860b", "TLP:RED": "#c0392b"}.get(tlp, "#444444")))
        largeur, hauteur = A4
        canvas.drawCentredString(largeur / 2, hauteur - 12 * mm, tlp)
        canvas.drawCentredString(largeur / 2, 8 * mm, tlp)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#8b97a6"))
        canvas.drawRightString(largeur - 18 * mm, 8 * mm,
                               f"page {canvas.getPageNumber()}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(chemin), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=20 * mm, bottomMargin=16 * mm,
        title=f"OCTUPUS MCP — journal du {jour}",
        author="OCTUPUS MCP",
    )

    histoire = []

    # ---- Page de garde ------------------------------------------------
    # Le logo est un ornement : son absence ne doit jamais empecher la
    # production du rapport.
    try:
        if config.LOGO_PATH.exists():
            from reportlab.lib.utils import ImageReader
            l_px, h_px = ImageReader(str(config.LOGO_PATH)).getSize()
            largeur = 38 * mm
            histoire.append(Image(str(config.LOGO_PATH), width=largeur,
                                  height=largeur * h_px / l_px))
            histoire.append(Spacer(1, 4 * mm))
    except Exception as exc:
        log.info("Logo absent du rapport : %s", type(exc).__name__)

    histoire.append(Paragraph("OCTUPUS MCP — journal d'analyse", titre))
    histoire.append(Paragraph(
        f"Journee du {jour} &nbsp;·&nbsp; {bilan['count']} indicateur(s) "
        f"analyse(s) &nbsp;·&nbsp; genere le "
        f"{datetime.now().strftime('%d/%m/%Y a %H:%M')}", sous))
    histoire.append(Spacer(1, 6 * mm))

    # ---- Repartition --------------------------------------------------
    histoire.append(Paragraph("Repartition des verdicts", h2))
    repartition = bilan.get("distribution") or {}
    if repartition:
        lignes = [["Classement", "Nombre", "Part"]]
        total = max(1, bilan["count"])
        for bande in ("malveillant_confirme", "probablement_malveillant",
                      "suspect", "suspect_faible", "benin", "indetermine"):
            n = repartition.get(bande, 0)
            if not n:
                continue
            lignes.append([LIBELLE_BANDE.get(bande, bande), str(n),
                           f"{100 * n / total:.0f} %"])
        table = Table(lignes, colWidths=[70 * mm, 25 * mm, 25 * mm])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f6")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8d2dc")),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        histoire.append(table)
    else:
        histoire.append(Paragraph("Aucune analyse ce jour.", corps))

    # ---- Types --------------------------------------------------------
    par_type = bilan.get("by_type") or {}
    if par_type:
        histoire.append(Paragraph("Types d'indicateurs", h2))
        lignes = [["Type", "Nombre"]] + [
            [t, str(n)] for t, n in sorted(par_type.items(), key=lambda x: -x[1])]
        table = Table(lignes, colWidths=[70 * mm, 25 * mm])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f6")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8d2dc")),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ]))
        histoire.append(table)

    if bilan.get("degraded"):
        histoire.append(Spacer(1, 4 * mm))
        histoire.append(Paragraph(
            f"<b>{bilan['degraded']} analyse(s) produite(s) en mode degrade</b> "
            f"— certaines sources etaient injoignables. Les verdicts "
            f"concernes reposent sur une couverture reduite.", corps))

    # ---- Les plus menacants -------------------------------------------
    notables = [e for e in (bilan.get("notable") or [])
                if float(e.get("score") or 0) > 0]
    if notables:
        histoire.append(Paragraph("Indicateurs les plus menacants", h2))
        lignes = [["Indicateur", "Type", "Score", "Classement", "Sources",
                   "Analyses"]]
        for e in notables:
            lignes.append([
                Paragraph(_x(str(e.get("ioc", ""))[:70]), petit),
                e.get("type", ""),
                f"{e.get('score', 0)}",
                LIBELLE_BANDE.get(e.get("band", ""), e.get("band", "")),
                f"{e.get('sources_responding', 0)}/{e.get('sources_total', 0)}",
                # Un indicateur repasse plusieurs fois dans la journee ne
                # gagne pas de lignes : il gagne un compteur.
                f"{e.get('analyses', 1)}",
            ])
        table = Table(lignes, colWidths=[62 * mm, 16 * mm, 14 * mm, 38 * mm,
                                         17 * mm, 18 * mm], repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f6")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8d2dc")),
            ("ALIGN", (2, 1), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]
        for i, e in enumerate(notables, start=1):
            teinte = COULEUR_BANDE.get(e.get("band", ""), "#333333")
            style.append(("TEXTCOLOR", (3, i), (3, i), colors.HexColor(teinte)))
        table.setStyle(TableStyle(style))
        histoire.append(table)

    # ---- Detail complet ------------------------------------------------
    entrees_triees = sorted(entrees, key=lambda e: -float(e.get("score") or 0))
    if entrees_triees:
        histoire.append(PageBreak())
        histoire.append(Paragraph("Detail des analyses du jour", h2))
        lignes = [["Heure", "Indicateur", "Type", "TLP", "Score", "Confiance"]]
        for e in entrees_triees:
            heure = str(e.get("at", ""))[11:19]
            lignes.append([
                heure,
                Paragraph(_x(str(e.get("ioc", ""))[:66]), petit),
                e.get("type", ""),
                str(e.get("tlp", "")).replace("TLP:", ""),
                f"{e.get('score', 0)}",
                f"{float(e.get('confidence') or 0):.0%}",
            ])
        table = Table(lignes, colWidths=[16 * mm, 74 * mm, 17 * mm, 15 * mm,
                                         15 * mm, 20 * mm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f6")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d5dde5")),
            ("ALIGN", (2, 1), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        histoire.append(table)

    # ---- Mentions -------------------------------------------------------
    histoire.append(Spacer(1, 6 * mm))
    histoire.append(Paragraph(
        "Les scores de ce rapport sont calcules par tools/correlator.py, "
        "par une fonction deterministe et reproductible. Aucun modele de "
        "langage n'intervient dans leur calcul. Aucun contenu de fichier "
        "n'a ete transmis a un tiers : seuls les indicateurs analyses "
        "(empreintes, adresses, domaines, URL) ont pu etre soumis aux sources "
        "externes, selon leur niveau TLP.", petit))
    histoire.append(Spacer(1, 2 * mm))
    histoire.append(Paragraph(
        f"Ce document est classe {tlp} — le niveau le plus restrictif "
        f"rencontre parmi les analyses du jour. Le diffuser au-dela de ce "
        f"perimetre serait la divulgation que le cloisonnement vise a "
        f"empecher.", petit))

    doc.build(histoire, onFirstPage=_marquage, onLaterPages=_marquage)
    log.info("Rapport journalier genere : %s", chemin.name)
    return chemin
