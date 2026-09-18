"""Rattachement au referentiel MITRE ATT&CK.

Rien, dans une adresse IP, ne designe intrinsequement une technique
adverse. Le rattachement ne peut donc pas etre devine : il s'appuie sur
trois sources de donnees factuelles, par ordre de priorite decroissante.

  PRIORITE 1  champ `attack_ids` des publications AlienVault OTX
              L'auteur a explicitement associe la technique. L'information
              est DECLAREE, pas deduite.

  PRIORITE 2  famille de malware (MalwareBazaar, ThreatFox, Hybrid
              Analysis) mise en correspondance avec les techniques
              documentees pour cette famille dans le bundle STIX officiel.

  PRIORITE 3  nature du service expose (Shodan / InternetDB). Un service
              de commande et controle sur un port connu SUGGERE une
              tactique ; c'est toujours presente comme hypothese, jamais
              comme fait etabli.

REGLE ABSOLUE : toute technique affichee porte la source qui l'a fournie
et son niveau de priorite. Aucune technique issue d'une inference du
modele de langage n'est presentee a l'utilisateur. Un rattachement invente
est pire qu'un rattachement absent : il oriente l'analyste vers une
fausse piste.
"""
from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path

import config

log = logging.getLogger("threat_intel.mitre")

_BUNDLE = config.FEED_FILES["mitre_attack"]

_TACTIC_FR = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Developpement de ressources",
    "initial-access": "Acces initial",
    "execution": "Execution",
    "persistence": "Persistance",
    "privilege-escalation": "Elevation de privileges",
    "defense-evasion": "Contournement des defenses",
    "credential-access": "Acces aux identifiants",
    "discovery": "Decouverte",
    "lateral-movement": "Deplacement lateral",
    "collection": "Collecte",
    "command-and-control": "Commande et controle",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


class ATTACKIndex:
    """Index du bundle STIX officiel, charge une fois et garde en memoire."""

    def __init__(self, path: Path = _BUNDLE) -> None:
        self.path = path
        self.techniques: dict[str, dict] = {}
        self.groups_by_technique: dict[str, list[str]] = {}
        self.mitigations_by_technique: dict[str, list[str]] = {}
        self.loaded = False

    @property
    def available(self) -> bool:
        return self.path.exists() and self.path.stat().st_size > 0

    def load(self) -> bool:
        if self.loaded:
            return True
        if not self.available:
            log.warning("Bundle MITRE absent (%s) — lancer scripts/bootstrap.py.",
                        self.path.name)
            return False
        try:
            bundle = json.loads(self.path.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError) as exc:
            log.warning("Bundle MITRE illisible : %s", exc)
            return False

        objects = bundle.get("objects", [])
        by_ref: dict[str, dict] = {}
        relationships: list[dict] = []

        for obj in objects:
            otype = obj.get("type")
            if otype == "relationship":
                relationships.append(obj)
                continue
            ref = obj.get("id")
            if ref:
                by_ref[ref] = obj
            if otype != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            tid = _external_id(obj)
            if not tid:
                continue
            tactics = [
                _TACTIC_FR.get(p.get("phase_name", ""), p.get("phase_name", ""))
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ]
            self.techniques[tid] = {
                "id": tid,
                "name": obj.get("name", ""),
                "tactics": tactics,
                "tactic": tactics[0] if tactics else "",
                "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
                "description": (obj.get("description") or "").split("\n")[0][:300],
                "url": _external_url(obj),
                "_ref": ref,
            }

        ref_to_tid = {v["_ref"]: k for k, v in self.techniques.items()}

        for rel in relationships:
            target = ref_to_tid.get(rel.get("target_ref"))
            if not target:
                continue
            source = by_ref.get(rel.get("source_ref")) or {}
            kind = rel.get("relationship_type")
            if kind == "uses" and source.get("type") == "intrusion-set":
                name = source.get("name")
                if name:
                    self.groups_by_technique.setdefault(target, []).append(name)
            elif kind == "mitigates" and source.get("type") == "course-of-action":
                name = source.get("name")
                if name:
                    self.mitigations_by_technique.setdefault(target, []).append(name)

        for d in (self.groups_by_technique, self.mitigations_by_technique):
            for key in d:
                d[key] = sorted(set(d[key]))

        self.loaded = True
        log.info("Bundle MITRE charge : %d techniques.", len(self.techniques))
        return True

    def get(self, technique_id: str) -> dict | None:
        if not self.load():
            return None
        tid = str(technique_id).strip().upper()
        entry = self.techniques.get(tid)
        if entry is None and "." in tid:
            entry = self.techniques.get(tid.split(".")[0])
        if entry is None:
            return None
        return {
            "id": entry["id"],
            "name": entry["name"],
            "tactic": entry["tactic"],
            "tactics": entry["tactics"],
            "description": entry["description"],
            "url": entry["url"],
            "is_subtechnique": entry["is_subtechnique"],
            "groups": self.groups_by_technique.get(entry["id"], [])[:8],
            "mitigations": self.mitigations_by_technique.get(entry["id"], [])[:8],
        }


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _external_url(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url", "")
    return ""


@lru_cache(maxsize=1)
def index() -> ATTACKIndex:
    idx = ATTACKIndex()
    idx.load()
    return idx


# Priorite du rattachement selon la source qui l'a fourni
_PRIORITY = {
    "otx": 1,
    "malwarebazaar": 2, "threatfox": 2, "hybrid_analysis": 2, "malpedia": 2,
    "feodo": 2, "urlhaus": 2, "cybercrimetracker": 2, "abuseipdb": 2,
    "shodan_internetdb": 3, "shodan": 3, "greynoise": 3,
}
_PRIORITY_LABEL = {
    1: "declare par la source (champ attack_ids)",
    2: "documente pour la famille de malware identifiee",
    3: "hypothese fondee sur le service expose",
}


def enrich(raw_techniques: list[dict]) -> list[dict]:
    """Complete des identifiants bruts avec leur fiche officielle.

    `raw_techniques` provient de tools.correlator._collect_mitre : chaque
    entree porte deja la liste des sources qui l'ont fournie.
    """
    idx = index()
    out: list[dict] = []

    for item in raw_techniques:
        tid = str(item.get("id", "")).strip().upper()
        if not tid:
            continue
        sources = item.get("sources", []) or []
        priority = min((_PRIORITY.get(s, 3) for s in sources), default=3)

        entry = {
            "id": tid,
            "name": "",
            "tactic": "",
            "description": "",
            "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
            "groups": [],
            "mitigations": [],
            "sources": sources,
            "priority": priority,
            "basis": _PRIORITY_LABEL[priority],
        }

        fiche = idx.get(tid)
        if fiche:
            entry.update({
                "name": fiche["name"],
                "tactic": fiche["tactic"],
                "description": fiche["description"],
                "url": fiche["url"] or entry["url"],
                "groups": fiche["groups"],
                "mitigations": fiche["mitigations"],
            })
        else:
            entry["name"] = "(fiche non disponible hors ligne)"

        out.append(entry)

    out.sort(key=lambda e: (e["priority"], e["id"]))
    return out


def summarize(techniques: list[dict]) -> str:
    """Restitution textuelle du rattachement, avec sa justification."""
    if not techniques:
        return "Aucune technique MITRE ATT&CK rattachee par une source."

    lines = ["Rattachement MITRE ATT&CK (chaque technique porte sa source) :"]
    for t in techniques:
        line = f"  {t['id']:<12} {t['name']}"
        if t["tactic"]:
            line += f"  [{t['tactic']}]"
        lines.append(line)
        lines.append(
            f"               priorite {t['priority']} — {t['basis']} "
            f"(source : {', '.join(t['sources']) or 'n/c'})"
        )
        if t["groups"]:
            lines.append(f"               groupes connus : {', '.join(t['groups'][:4])}")
        if t["mitigations"]:
            lines.append(f"               mitigations : {', '.join(t['mitigations'][:3])}")
    return "\n".join(lines)


def status() -> dict:
    idx = index()
    return {
        "bundle_available": idx.available,
        "bundle_path": str(idx.path),
        "techniques_indexed": len(idx.techniques),
        "note": (
            "Rattachement toujours sourcé. Aucune technique n'est deduite "
            "par un modele de langage."
        ),
    }
