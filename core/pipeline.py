"""Chaine d'analyse complete d'un indicateur.

Module ajoute a la structure initiale : les neuf outils MCP partagent
exactement la meme sequence d'analyse, et la dupliquer neuf fois serait
le meilleur moyen de la voir diverger.

    valider -> collecter (5 niveaux) -> scorer -> rattacher MITRE
            -> evaluer le mode degrade -> restituer

Note d'architecture sur le modele de langage : dans une solution MCP, le
LLM est normalement le CLIENT (Claude Desktop), pas un composant du
serveur. Le serveur lui renvoie un verdict deja calcule et des champs
types ; c'est le client qui redige la narration. Cette repartition n'est
pas un detail de confort — c'est ce qui rend l'injection de prompt
indirecte inoffensive sur le score (REQ-S-04).

Un second chemin existe, OPTIONNEL et desactive par defaut : core/narrator.py
peut faire rediger ce resume par un modele distant. Il ne change rien a la
propriete ci-dessus — le score est calcule avant, par une fonction
deterministe — mais il introduit un cout de confidentialite reel, puisque
appeler un fournisseur externe divulgue l'indicateur investigue. Il est
donc bloque en dur sur TLP:AMBER et TLP:RED. Voir core/narrator.py.
"""
from __future__ import annotations

import logging
import time
from typing import Any

from config import SourceLevel
from core import degraded_mode, narrator, source_manager
from core.models import IOC, Analysis
from core.sanitizer import build_llm_payload
from core.tlp import TLPGate, TLPLevel
from tools import correlator, ioc_detector, mitre, vuln_enrichment

log = logging.getLogger("threat_intel.pipeline")


async def analyze_ioc(
    raw: str,
    *,
    tlp: str | TLPLevel | None = None,
    max_level: SourceLevel = SourceLevel.QUOTA_API,
    allow_early_stop: bool = True,
    only: set[str] | None = None,
    prebuilt: IOC | None = None,
    on_progress=None,
) -> Analysis:
    """Analyse complete d'un indicateur unique.

    Leve ValidationError si l'entree est irrecevable — un refus explicite
    vaut mieux qu'une analyse menee sur une valeur mal interpretee.
    """
    started = time.monotonic()

    ioc = prebuilt or ioc_detector.build(raw, tlp)
    gate = TLPGate(level=ioc.tlp)

    # La sonde de connectivite ouvre des connexions TCP vers des resolveurs
    # publics. Sous TLP:AMBER ou RED, « zero sortie reseau » doit etre vrai
    # au sens strict : on ne sonde pas. Le cloisonnement interdit de toute
    # facon toute source externe, donc l'etat du reseau est sans objet.
    #
    # `online` vaut alors None : « non sonde », ce qui n'est ni « en ligne »
    # ni « hors ligne » (voir degraded_mode).
    online = (None if ioc.tlp.restricted
              else await degraded_mode.check_connectivity())
    if online is False:
        max_level = min(max_level, SourceLevel.LOCAL_FEED)

    report = await source_manager.collect(
        ioc, gate=gate, max_level=max_level,
        allow_early_stop=allow_early_stop, only=only,
        on_progress=on_progress,
    )

    # Enrichissement des vulnerabilites exposees. Il s'execute apres la
    # collecte parce qu'il depend de ce que les sources ont rendu : les CVE
    # remontees par InternetDB sont croisees avec CISA KEV et Exploit-DB.
    # Le resultat entre dans la formule comme une source a part entiere,
    # et non comme un bonus applique en douce au score.
    try:
        report.results.extend(
            await vuln_enrichment.enrich(ioc, report.results, gate)
        )
    except Exception as exc:
        log.warning("Enrichissement des vulnerabilites ignore : %s",
                    type(exc).__name__)

    analysis = correlator.correlate(ioc, report.results)
    # Techniques que le bundle MITRE documente pour la famille identifiee par
    # les sources (priorite 2). Seules les reponses exploitables comptent.
    familles = [r.malware_family for r in analysis.responding if r.malware_family]
    analysis.mitre_techniques = mitre.enrich(
        mitre.ajouter_techniques_de_famille(analysis.mitre_techniques, familles))
    analysis.tlp_summary = gate.summary()
    analysis.duration_s = time.monotonic() - started

    analysis._collection = {
        "levels_used": report.levels_used,
        "stopped_early": report.stopped_early,
        "quota_calls_saved": report.quota_saved,
        "online": online,
    }

    degraded_mode.apply(analysis, online=online)

    # Redaction narrative optionnelle. Desactivee par defaut, bloquee sur
    # TLP:AMBER et RED, et sans aucun effet sur le score : si elle echoue
    # ou ment, le verdict chiffre est inchange.
    if narrator.is_enabled():
        try:
            analysis.narrative = await narrator.narrate(analysis, gate=gate)
        except Exception as exc:
            log.info("Redaction narrative ignoree : %s", type(exc).__name__)

    return analysis


def _fraicheur(r, analysis: Analysis) -> float:
    """Facteur de fraicheur applique a ce verdict."""
    return round(correlator.freshness_factor(
        r.observed_at, float(analysis.ioc.half_life_days)), 4)


def render(analysis: Analysis, *, verbose: bool = True) -> dict[str, Any]:
    """Construit la reponse transmise au client MCP.

    Deux blocs distincts :
      * `verdict` — champs types, deja calcules, que le client peut
        restituer tels quels ;
      * `audit` — la decomposition complete du calcul (REQ-S-08), pour que
        le score soit refaisable a la main.
    """
    payload = build_llm_payload(analysis.to_dict())
    comp = analysis._computation or {}
    coll = analysis._collection or {}

    out: dict[str, Any] = {
        "verdict": {
            "ioc": analysis.ioc.value,
            "type": analysis.ioc.type.value,
            "tlp": analysis.ioc.tlp.value,
            "score": round(analysis.score, 1),
            "band": analysis.band,
            "confidence": round(analysis.confidence, 3),
            "recommended_action": analysis.recommended_action,
            "sources_responding": len(analysis.responding),
            "sources_total": len(analysis.results),
            "analyzed_in_seconds": round(analysis.duration_s, 2),
        },
        "contributing_sources": [
            {
                "source": r.source,
                "level": r.level.name,
                "status": r.status,
                "normalized_score": round(r.score, 3),
                "weight": r.weight,
                "effective_weight": round(r.effective_weight, 2),
                "from_cache": r.from_cache,
                "observed_at": r.observed_at.isoformat() if r.observed_at else None,
                "freshness": _fraicheur(r, analysis),
                "mitre": list(r.mitre),
                "error": r.error,
                # Donnees brutes de la source : ports, CVE, ASN, pays,
                # familles de malware, etiquettes. Elles etaient calculees
                # puis jetees ; l'analyste doit pouvoir les consulter.
                "data": r.data,
                "evidence": list(r.evidence),
            }
            for r in sorted(analysis.results,
                            key=lambda x: (not x.responded, -x.score, x.source))
        ],
        "mitre_attack": analysis.mitre_techniques,
        "tlp_summary": analysis.tlp_summary,
        "safe_payload_for_narration": payload,
    }

    if analysis.adjustments:
        out["score_adjustments"] = analysis.adjustments
    if analysis.tlp_summary.get("restriction_notice"):
        out["tlp_restriction"] = analysis.tlp_summary
    if analysis.degraded:
        out["degraded_mode"] = {
            "active": True,
            "notice": analysis.degraded_notice,
        }

    if analysis.narrative:
        out["narrative"] = {
            "text": analysis.narrative,
            "generated_by": "modele de langage externe",
            "affects_score": False,
            "note": (
                "Redaction uniquement. Le score et le classement ci-dessus "
                "sont calcules par tools/correlator.py, hors de tout modele."
            ),
        }

    vuln = next((r for r in analysis.results if r.source == "cisa_kev"), None)
    if vuln is not None and vuln.data.get("cve_count"):
        out["exposed_vulnerabilities"] = vuln.data
        out["vulnerability_summary"] = vuln_enrichment.summarize(vuln)

    if verbose:
        out["audit"] = {
            "formula": comp.get("formula"),
            "numerator": comp.get("numerator"),
            "denominator": comp.get("denominator"),
            "raw_score": comp.get("raw_score"),
            "final_score": comp.get("final_score"),
            "half_life_days": comp.get("half_life_days"),
            # Les QUATRE facteurs de la confiance, pas trois. Le facteur
            # temporel etait calcule par le correlateur mais absent d'ici :
            # un lecteur qui recalculait couverture x concordance x ampleur
            # trouvait un produit superieur a la confiance publiee, sans
            # pouvoir expliquer l'ecart autrement qu'en lisant le texte.
            "coverage": comp.get("coverage"),
            "concordance": comp.get("concordance"),
            "breadth": comp.get("breadth"),
            "temporal_factor": comp.get("temporal_factor"),
            "temporal_coverage": comp.get("temporal_coverage"),
            "temporal_floor": comp.get("temporal_floor"),
            "undated_sources": comp.get("undated_sources", []),
            "sources_responding": comp.get("sources_responding"),
            "sources_attempted": comp.get("sources_attempted"),
            "contributions": comp.get("contributions", []),
            "levels_queried": coll.get("levels_used", []),
            "stopped_early": coll.get("stopped_early", False),
            "quota_calls_saved": coll.get("quota_calls_saved", 0),
            "computed_by": (
                "tools/correlator.py — fonction deterministe, hors modele de langage"
            ),
        }
        out["explanation"] = correlator.explain(analysis)
        if analysis.mitre_techniques:
            out["mitre_explanation"] = mitre.summarize(analysis.mitre_techniques)

    return out


def render_text(analysis: Analysis) -> str:
    """Restitution lisible en terminal, pour la demonstration."""
    v = analysis
    bar_len = 32
    filled = int(round(v.score / 100 * bar_len))
    bar = "#" * filled + "." * (bar_len - filled)

    lines = [
        "=" * 66,
        f" {v.ioc.value}  [{v.ioc.type.value}]  {v.ioc.tlp.value}",
        "=" * 66,
        f" Score      [{bar}] {v.score:.0f}/100",
        f" Classement {v.band}",
        f" Confiance  {v.confidence:.0%}  "
        f"({len(v.responding)}/{len(v.results)} sources)",
        f" Action     {v.recommended_action}",
        "",
    ]

    if v.degraded and v.degraded_notice:
        lines += [v.degraded_notice, ""]

    responding = sorted(v.responding, key=lambda r: -r.score)
    if responding:
        lines.append(" Sources ayant repondu :")
        for r in responding:
            flag = "cache" if r.from_cache else r.level.name.lower()
            lines.append(f"   [{r.score:.2f}] {r.source:<20} w={r.weight:<3} ({flag})")
            for note in r.evidence[:1]:
                lines.append(f"          {note}")
        lines.append("")

    if v.mitre_techniques:
        lines.append(mitre.summarize(v.mitre_techniques))
        lines.append("")

    lines.append(correlator.explain(v))
    return "\n".join(lines)
