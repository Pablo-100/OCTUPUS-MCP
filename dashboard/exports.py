"""Exports de session — JSON, CSV et STIX 2.1.

Pourquoi STIX
-------------
Un outil de renseignement qui ne sait pas exporter au format STIX est un
cul-de-sac : ses conclusions restent prisonnieres de son interface. STIX
2.1 est le format d'echange du secteur, accepte par MISP, OpenCTI,
ThreatConnect et Anomali. Un bundle exporte ici s'importe directement
dans ces plateformes.

Correspondance retenue
----------------------
  Analyse           -> `indicator` (avec un motif STIX) + `sighting`
  Technique MITRE   -> `attack-pattern` reference par l'indicateur
  Classification    -> marquage TLP normalise (`marking-definition`)
  Score et confiance -> `confidence` STIX (0-100) + champs d'extension

Le champ `confidence` de STIX exprime la confiance dans l'affirmation,
pas la severite : on y place donc notre niveau de confiance, et le score
de menace va dans une propriete d'extension explicitement nommee. Les
confondre produirait des donnees fausses chez le destinataire.
"""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

# Marquages TLP officiels du FIRST, identifiants normalises par OASIS.
# Ils doivent etre repris a l'identique : un destinataire les reconnait.
_TLP_MARKINGS = {
    "TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "TLP:RED":   "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

# Motif STIX par type d'indicateur
_MOTIFS = {
    "ip": "[ipv4-addr:value = '{v}']",
    "domain": "[domain-name:value = '{v}']",
    "url": "[url:value = '{v}']",
    "md5": "[file:hashes.'MD5' = '{v}']",
    "sha1": "[file:hashes.'SHA-1' = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
}

_LABELS = {
    "benin": "benign",
    "suspect_faible": "anomalous-activity",
    "suspect": "anomalous-activity",
    "probablement_malveillant": "malicious-activity",
    "malveillant_confirme": "malicious-activity",
    "indetermine": "unknown",
}


def _id(prefixe: str) -> str:
    return f"{prefixe}--{uuid.uuid4()}"


def _horodatage(dt: datetime | None = None) -> str:
    d = dt or datetime.now(timezone.utc)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ---------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------
def vers_json(analyses: list) -> str:
    """Export fidele : tout ce que le moteur a produit, sans perte."""
    return json.dumps({
        "tool": "OCTUPUS MCP",
        "format": "octupus-session/1.0",
        "generated_at": _horodatage(),
        "count": len(analyses),
        "analyses": [a.to_dict() for a in analyses],
    }, ensure_ascii=False, indent=2, default=str)


# ---------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------
def vers_csv(analyses: list) -> str:
    """Tableur. Une ligne par indicateur, colonnes en anglais."""
    tampon = io.StringIO()
    w = csv.writer(tampon, lineterminator="\n")
    w.writerow([
        "indicator", "type", "threat_score", "band", "confidence",
        "tlp", "sources_responding", "sources_total", "degraded",
        "mitre_techniques", "top_evidence", "analyzed_at_utc",
    ])
    for a in sorted(analyses, key=lambda x: -x.score):
        preuve = next((r.evidence[0] for r in sorted(a.responding,
                                                     key=lambda x: -x.score)
                       if r.evidence), "")
        w.writerow([
            a.ioc.value, a.ioc.type.value, round(a.score, 1), a.band,
            round(a.confidence, 3), a.ioc.tlp.value,
            len(a.responding), len(a.results), "yes" if a.degraded else "no",
            " ".join(t["id"] for t in a.mitre_techniques),
            preuve, _horodatage(a.started_at),
        ])
    return tampon.getvalue()


# ---------------------------------------------------------------------
# STIX 2.1
# ---------------------------------------------------------------------
def vers_stix(analyses: list) -> str:
    """Bundle STIX 2.1 importable dans MISP, OpenCTI ou ThreatConnect."""
    maintenant = _horodatage()
    objets: list[dict] = []

    identite = {
        "type": "identity", "spec_version": "2.1",
        "id": "identity--8c9a4f21-6d3b-4e15-9f2a-3b7c1d5e8a04",
        "created": maintenant, "modified": maintenant,
        "name": "OCTUPUS MCP",
        "identity_class": "system",
        "description": ("Threat intelligence aggregation server. Scores are "
                        "computed by a deterministic function, never by a "
                        "language model."),
    }
    objets.append(identite)

    techniques_vues: dict[str, str] = {}

    for a in analyses:
        motif = _MOTIFS.get(a.ioc.type.value)
        if not motif:
            continue   # un chemin de fichier local n'est pas un IOC partageable

        valeur = a.ioc.value.replace("'", "\\'")
        marquage = _TLP_MARKINGS.get(a.ioc.tlp.value)
        vu = _horodatage(a.started_at)

        indicateur = {
            "type": "indicator", "spec_version": "2.1",
            "id": _id("indicator"),
            "created_by_ref": identite["id"],
            "created": vu, "modified": vu,
            "name": f"{a.ioc.type.value.upper()} {a.ioc.value}",
            "description": _description(a),
            "indicator_types": [_LABELS.get(a.band, "unknown")],
            "pattern": motif.format(v=valeur),
            "pattern_type": "stix",
            "valid_from": vu,
            # STIX : la confiance porte sur l'affirmation, pas sur la
            # severite. On y place notre niveau de confiance.
            "confidence": int(round(a.confidence * 100)),
            "labels": [a.band.replace("_", "-")],
            "x_octupus_threat_score": round(a.score, 1),
            "x_octupus_band": a.band,
            "x_octupus_sources_responding": len(a.responding),
            "x_octupus_sources_total": len(a.results),
            "x_octupus_degraded": a.degraded,
            "x_octupus_contributing_sources": [
                {"source": r.source, "normalized": round(r.score, 3),
                 "weight": r.weight, "status": r.status}
                for r in a.responding
            ],
        }
        if marquage:
            indicateur["object_marking_refs"] = [marquage]

        refs = []
        for t in a.mitre_techniques:
            tid = t.get("id")
            if not tid:
                continue
            if tid not in techniques_vues:
                ap = {
                    "type": "attack-pattern", "spec_version": "2.1",
                    "id": _id("attack-pattern"),
                    "created": maintenant, "modified": maintenant,
                    "name": t.get("name") or tid,
                    "description": t.get("description", ""),
                    "external_references": [{
                        "source_name": "mitre-attack",
                        "external_id": tid,
                        "url": t.get("url") or
                               f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                    }],
                }
                if t.get("tactic"):
                    ap["kill_chain_phases"] = [{
                        "kill_chain_name": "mitre-attack",
                        "phase_name": _phase(t["tactic"]),
                    }]
                techniques_vues[tid] = ap["id"]
                objets.append(ap)
            refs.append(techniques_vues[tid])

        objets.append(indicateur)

        for ref in refs:
            objets.append({
                "type": "relationship", "spec_version": "2.1",
                "id": _id("relationship"),
                "created": vu, "modified": vu,
                "relationship_type": "indicates",
                "source_ref": indicateur["id"],
                "target_ref": ref,
            })

        objets.append({
            "type": "sighting", "spec_version": "2.1",
            "id": _id("sighting"),
            "created_by_ref": identite["id"],
            "created": vu, "modified": vu,
            "first_seen": vu, "last_seen": vu,
            "count": 1,
            "sighting_of_ref": indicateur["id"],
            "description": (f"Observed by OCTUPUS MCP across "
                            f"{len(a.responding)} responding sources."),
        })

    return json.dumps({
        "type": "bundle",
        "id": _id("bundle"),
        "objects": objets,
    }, ensure_ascii=False, indent=2)


def _description(a) -> str:
    """Résumé en anglais — la langue d'échange du renseignement."""
    parties = [
        f"Threat score {a.score:.0f}/100 ({a.band.replace('_', ' ')}), "
        f"confidence {a.confidence:.0%}, based on {len(a.responding)} "
        f"responding source(s) out of {len(a.results)}."
    ]
    fortes = [r for r in a.responding if r.score >= 0.5]
    if fortes:
        parties.append("Flagged by: " + ", ".join(
            f"{r.source} ({r.score:.2f})" for r in sorted(
                fortes, key=lambda x: -x.score)[:6]) + ".")
    if a.degraded:
        parties.append("WARNING: produced in degraded mode — data may be stale.")
    parties.append("Score computed by a deterministic function, not by a "
                   "language model.")
    return " ".join(parties)


# Tactiques MITRE : notre libelle francais -> phase STIX normalisee
_PHASES = {
    "reconnaissance": "reconnaissance",
    "developpement de ressources": "resource-development",
    "acces initial": "initial-access",
    "execution": "execution",
    "persistance": "persistence",
    "elevation de privileges": "privilege-escalation",
    "contournement des defenses": "defense-evasion",
    "acces aux identifiants": "credential-access",
    "decouverte": "discovery",
    "deplacement lateral": "lateral-movement",
    "collecte": "collection",
    "commande et controle": "command-and-control",
    "exfiltration": "exfiltration",
    "impact": "impact",
}


def _phase(tactique: str) -> str:
    import unicodedata
    plat = "".join(c for c in unicodedata.normalize("NFD", tactique.lower())
                   if unicodedata.category(c) != "Mn")
    return _PHASES.get(plat, plat.replace(" ", "-"))


FORMATS = {
    "json": (vers_json, "application/json", "json"),
    "csv": (vers_csv, "text/csv", "csv"),
    "stix": (vers_stix, "application/stix+json", "stix.json"),
}
