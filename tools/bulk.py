"""Traitement en masse depuis un CSV — outil MCP n.8.

Le probleme central du traitement en masse n'est pas le calcul, c'est le
quota : VirusTotal accepte 4 requetes par minute. Interroger directement
cinq cents indicateurs demanderait plus de deux heures.

La solution est la strategie hierarchisee (contrainte n.9). Chaque niveau
absorbe une partie du lot, de sorte que le niveau couteux ne traite que le
residu :

    500 indicateurs
      -> cache local           (cout nul)        ~320 resolus
      -> feeds locaux          (cout nul)         ~85 resolus
      -> APIs sans quota       (reseau, libre)    ~55 resolus
      -> APIs a quota strict                       ~40 requetes

Le gain n'est pas seulement de temps : chaque requete evitee est aussi une
divulgation evitee. Performance et confidentialite vont ici dans le meme
sens.
"""
from __future__ import annotations

import asyncio
import csv
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import config
from config import SourceLevel
from core import pipeline
from core.models import Analysis, IOC
from core.rate_limiter import limiter
from core.tlp import TLPLevel
from core import validators
from tools import ioc_detector
from tools.file_analyzer import FileAnalysisError, _safe_path

log = logging.getLogger("threat_intel.bulk")

MAX_ROWS = 2000
_CONCURRENCY = 6


@dataclass
class BulkResult:
    """Bilan d'un lot traite."""
    source_file: str
    total_rows: int = 0
    analyzed: int = 0
    rejected: list[dict] = field(default_factory=list)
    analyses: list[Analysis] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    duration_s: float = 0.0
    quota_snapshot: dict = field(default_factory=dict)
    format_warning: str | None = None

    @property
    def by_band(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for a in self.analyses:
            counts[a.band] = counts.get(a.band, 0) + 1
        return counts

    def sorted_analyses(self) -> list[Analysis]:
        """Tri par menace decroissante — l'analyste lit le haut de liste."""
        return sorted(self.analyses, key=lambda a: (-a.score, -a.confidence))

    def to_dict(self, *, detail_limit: int = 500) -> dict:
        ordered = self.sorted_analyses()
        return {
            "source_file": self.source_file,
            "rows_read": self.total_rows,
            "analyzed": self.analyzed,
            "rejected": self.rejected[:50],
            "rejected_count": len(self.rejected),
            "duration_s": round(self.duration_s, 1),
            "format_warning": self.format_warning,
            "distribution": self.by_band,
            "quota_usage": self.quota_snapshot,
            "results": [
                {
                    "ioc": a.ioc.value,
                    "type": a.ioc.type.value,
                    "score": round(a.score, 1),
                    "band": a.band,
                    "confidence": round(a.confidence, 3),
                    "sources_responding": len(a.responding),
                    "tlp": a.ioc.tlp.value,
                    "degraded": a.degraded,
                    "mitre": [t["id"] for t in a.mitre_techniques][:8],
                    "sources": [
                        {"source": r.source, "score": round(r.score, 3),
                         "weight": r.weight, "status": r.status,
                         "evidence": r.evidence[:1]}
                        for r in sorted(a.responding, key=lambda x: -x.score)
                    ],
                    "top_evidence": next(
                        (r.evidence[0] for r in sorted(a.responding,
                                                       key=lambda x: -x.score)
                         if r.evidence), ""),
                }
                for a in ordered[:detail_limit]
            ],
            "truncated": len(ordered) > detail_limit,
        }


# Part minimale de lignes valides pour que le fichier soit tenu pour une
# liste d'indicateurs. En dessous, les lignes rejetees ne sont PAS reproduites
# dans la reponse : le fichier est du texte quelconque (notes, configuration,
# code), et en renvoyer des extraits dans un message d'erreur revenait a lire
# n'importe quel fichier texte du poste au client MCP — donc a la
# conversation — alors que le projet promet qu'aucun contenu de fichier ne
# sort.
SEUIL_LISTE_INDICATEURS = 0.25


def _non_reproduite(valeur: str) -> str:
    return f"[ligne de {len(valeur)} caracteres, non reproduite]"


def read_csv(path_str: str, *,
             tlp: TLPLevel | None = None) -> tuple[list[IOC], list[dict]]:
    """Lit un CSV « type,valeur » et valide chaque ligne.

    Tolerant sur la forme : en-tete optionnel, colonne de type optionnelle
    (le type est alors detecte), separateur devine. Strict sur le fond :
    toute ligne invalide est rejetee avec son motif, jamais devinee.

    `tlp` est un PLANCHER : une ligne classifiee plus haut que lui conserve
    son niveau, une ligne moins classifiee le rejoint. Il ne peut jamais
    declasser une ligne.
    """
    path = _safe_path(path_str)
    plancher = tlp or TLPLevel.CLEAR

    # Le fichier doit d'abord etre du texte. Un binaire passe en CSV
    # produirait une avalanche de lignes rejetees plutot qu'un refus clair.
    brut = path.read_bytes()
    if b"\x00" in brut[:8192]:
        raise FileAnalysisError(
            f"{path.name} est un fichier binaire, pas une liste d'indicateurs."
        )
    try:
        raw = brut.decode("utf-8-sig")
    except UnicodeDecodeError:
        raw = brut.decode("latin-1", errors="replace")

    try:
        dialect = csv.Sniffer().sniff(raw[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    rows = list(csv.reader(raw.splitlines(), dialect))
    if not rows:
        raise FileAnalysisError("Fichier CSV vide.")

    # En-tete ?
    header = [c.strip().lower() for c in rows[0]]
    has_header = any(h in ("type", "valeur", "value", "ioc", "indicator")
                     for h in header)
    body = rows[1:] if has_header else rows

    if len(body) > MAX_ROWS:
        log.warning("CSV tronque a %d lignes (%d fournies).", MAX_ROWS, len(body))
        body = body[:MAX_ROWS]

    # Quelle colonne porte la valeur ?
    value_col = 0
    tlp_col: int | None = None
    if has_header:
        for i, h in enumerate(header):
            if h in ("valeur", "value", "ioc", "indicator"):
                value_col = i
            elif h == "tlp":
                tlp_col = i
        if value_col == 0 and header and header[0] == "type" and len(header) > 1:
            value_col = 1

    iocs: list[IOC] = []
    rejected: list[dict] = []
    seen: set[str] = set()

    for line_no, row in enumerate(body, start=2 if has_header else 1):
        if not row or all(not c.strip() for c in row):
            continue
        raw_value = row[value_col].strip() if len(row) > value_col else row[0].strip()
        if not raw_value or raw_value.startswith("#"):
            continue

        niveau = plancher
        if tlp_col is not None and len(row) > tlp_col and row[tlp_col].strip():
            # Un niveau illisible ne se traite pas comme CLEAR : dans le doute,
            # le plus restrictif (parse_prudent).
            niveau = TLPLevel.strictest(niveau, TLPLevel.parse_prudent(row[tlp_col]))

        try:
            ioc = ioc_detector.build(raw_value, niveau)
        except validators.ValidationError as exc:
            rejected.append({"line": line_no, "value": raw_value[:120],
                             "reason": str(exc)})
            continue

        key = f"{ioc.type.value}:{ioc.value}"
        if key in seen:
            continue
        seen.add(key)
        iocs.append(ioc)

    # Garde-fou : un fichier qui ne contient aucun indicateur valide n'est
    # pas une liste d'IOC. Rendre un rapport « reussi » sur un fichier de
    # code source serait trompeur — l'utilisateur croirait avoir analyse
    # quelque chose. Mieux vaut un refus explicite.
    if not iocs:
        raise FileAnalysisError(
            f"{path.name} ne contient aucun indicateur exploitable "
            f"({len(rejected)} ligne(s) examinee(s)). Par prudence, aucune "
            "ligne n'est reproduite ici. "
            "Format attendu : un indicateur par ligne, ou des colonnes "
            "type,valeur[,tlp]."
        )

    # Fichier peu ressemblant a une liste : on garde le decompte des rejets
    # mais on ne renvoie pas le contenu des lignes.
    examinees = len(iocs) + len(rejected)
    if examinees and len(iocs) / examinees < SEUIL_LISTE_INDICATEURS:
        for r in rejected:
            r["value"] = _non_reproduite(r["value"])
            # Le motif cite lui aussi la ligne (« Nom de domaine invalide :
            # '<ligne>' ») : il est remplace, pas seulement la valeur.
            r["reason"] = "ligne non reconnue comme un indicateur"

    return iocs, rejected


async def process(path_str: str, *, tlp: str | None = None,
                  max_level: SourceLevel = SourceLevel.QUOTA_API,
                  progress=None) -> BulkResult:
    """Traite un lot en respectant les quotas de chaque niveau."""
    import time
    started = time.monotonic()

    # Le niveau demande est lu AVANT la lecture du fichier : il sert de
    # plancher a chaque ligne, et conditionne la validation des URL internes.
    # Il etait auparavant applique APRES, en ecrasant le niveau propre a
    # chaque ligne — or la couche MCP transmet toujours « CLEAR » par defaut,
    # si bien qu'un CSV de lignes classifiees RED ou AMBER etait analyse comme
    # CLEAR et interroge aupres de sources publiques.
    plancher = TLPLevel.parse(tlp) if tlp else None
    iocs, rejected = read_csv(path_str, tlp=plancher)
    result = BulkResult(source_file=str(Path(path_str).name),
                        total_rows=len(iocs) + len(rejected),
                        rejected=rejected)

    # Densite d'indicateurs. Un vrai fichier d'IOC en contient presque a
    # chaque ligne ; un fichier de code ou un rapport n'en contient que
    # quelques-uns noyes dans du texte. On ne refuse pas — extraire les IOC
    # d'un rapport d'incident est un usage legitime — mais l'utilisateur
    # doit voir que le fichier ne ressemble pas a une liste.
    examinees = len(iocs) + len(rejected)
    if examinees >= 20 and len(iocs) / examinees < 0.25:
        result.format_warning = (
            f"Seules {len(iocs)} ligne(s) sur {examinees} contiennent un "
            f"indicateur exploitable ({len(iocs) / examinees:.0%}). Ce fichier "
            "ne ressemble pas a une liste d'IOC ; les indicateurs ci-dessous "
            "ont ete extraits d'un contenu heterogene et peuvent etre "
            "incidents plutot que suspects."
        )

    # La concurrence est volontairement basse : le rate limiter serialise
    # de toute facon les sources contraintes, et un parallelisme excessif
    # ne ferait qu'allonger les files d'attente.
    semaphore = asyncio.Semaphore(_CONCURRENCY)
    done = 0
    lock = asyncio.Lock()

    async def _one(ioc: IOC) -> Analysis | None:
        nonlocal done
        async with semaphore:
            try:
                analysis = await pipeline.analyze_ioc(
                    ioc.value, tlp=ioc.tlp, max_level=max_level,
                    allow_early_stop=True, prebuilt=ioc,
                )
            except Exception as exc:
                log.warning("Analyse de %s en echec : %s", ioc.value, exc)
                async with lock:
                    result.rejected.append({
                        "line": None, "value": ioc.value,
                        "reason": f"{type(exc).__name__}: {exc}",
                    })
                return None
            async with lock:
                done += 1
                if progress and done % 10 == 0:
                    progress(done, len(iocs))
            return analysis

    gathered = await asyncio.gather(*(_one(i) for i in iocs))
    result.analyses = [a for a in gathered if a is not None]
    result.analyzed = len(result.analyses)
    result.duration_s = time.monotonic() - started
    result.quota_snapshot = limiter.snapshot()
    return result


def to_csv(result: BulkResult, out_path: str | Path | None = None) -> Path:
    """Exporte le bilan en CSV, trie par menace decroissante."""
    out = Path(out_path) if out_path else (
        config.REPORTS_DIR /
        f"bulk_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )
    out.parent.mkdir(parents=True, exist_ok=True)

    with open(out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "ioc", "type", "score", "classement", "confiance",
            "sources_repondu", "tlp", "principale_preuve",
        ])
        for a in result.sorted_analyses():
            top = next((r.evidence[0] for r in sorted(a.responding,
                                                      key=lambda x: -x.score)
                        if r.evidence), "")
            writer.writerow([
                a.ioc.value, a.ioc.type.value, f"{a.score:.1f}", a.band,
                f"{a.confidence:.3f}", len(a.responding), a.ioc.tlp.value, top,
            ])
    return out
