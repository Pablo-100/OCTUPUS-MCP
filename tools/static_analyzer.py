"""Analyse statique de binaire — outil MCP n.7.

SANS AUCUNE EXECUTION (contrainte absolue n.3). Le fichier est ouvert en
lecture binaire seule ; aucun appel systeme d'execution n'existe dans ce
module. Il n'y a pas non plus de decompression automatique : une archive
voit son empreinte calculee telle quelle, ce qui neutralise les bombes de
decompression.

Ce que l'analyse produit :
  * les IOC codes en dur dans le binaire (adresses, domaines, URLs) ;
  * les cles de registre, indices de persistance ;
  * les imports sensibles, indices de comportement ;
  * l'entropie par section, indice d'empaquetage.

Ces indices sont des HYPOTHESES de comportement, pas des preuves. Un
programme legitime peut appeler VirtualAlloc. Ils sont donc presentes
comme tels, et leur rattachement MITRE est marque priorite 3.
"""
from __future__ import annotations

import logging
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import config
from core import validators
from tools import ioc_detector
from tools.file_analyzer import _safe_path, fingerprint

log = logging.getLogger("threat_intel.static")

# Imports dont la combinaison trahit un comportement offensif connu.
_SUSPECT_IMPORTS = {
    "createremotethread": ("Injection de code dans un autre processus", ["T1055"]),
    "ntcreatethreadex": ("Injection de code (API native)", ["T1055"]),
    "writeprocessmemory": ("Ecriture dans la memoire d'un autre processus", ["T1055"]),
    "virtualallocex": ("Allocation memoire distante", ["T1055"]),
    "virtualprotect": ("Changement de permissions memoire", ["T1055"]),
    "setwindowshookex": ("Installation d'un crochet clavier ou souris", ["T1056.001"]),
    "getasynckeystate": ("Lecture du clavier", ["T1056.001"]),
    "getkeystate": ("Lecture du clavier", ["T1056.001"]),
    "isdebuggerpresent": ("Detection de debogueur", ["T1622"]),
    "checkremotedebuggerpresent": ("Detection de debogueur", ["T1622"]),
    "ntqueryinformationprocess": ("Detection d'analyse", ["T1622"]),
    "createtoolhelp32snapshot": ("Enumeration des processus", ["T1057"]),
    "process32first": ("Enumeration des processus", ["T1057"]),
    "regsetvalueex": ("Ecriture dans le registre — persistance", ["T1547.001"]),
    "regcreatekeyex": ("Creation de cle de registre", ["T1547.001"]),
    "createservice": ("Creation de service — persistance", ["T1543.003"]),
    "schtasks": ("Tache planifiee — persistance", ["T1053.005"]),
    "internetopenurl": ("Telechargement distant", ["T1105"]),
    "urldownloadtofile": ("Telechargement de charge", ["T1105"]),
    "winhttpsendrequest": ("Communication HTTP", ["T1071.001"]),
    "wsastartup": ("Communication reseau brute", ["T1095"]),
    "connect": ("Connexion sortante", ["T1095"]),
    "cryptencrypt": ("Chiffrement de donnees", ["T1486"]),
    "cryptgenkey": ("Generation de cle de chiffrement", ["T1486"]),
    "shellexecute": ("Lancement de processus", ["T1059"]),
    "winexec": ("Lancement de processus", ["T1059"]),
    "createprocess": ("Lancement de processus", ["T1059"]),
    "loadlibrary": ("Chargement dynamique de bibliotheque", ["T1129"]),
    "getprocaddress": ("Resolution dynamique d'API", ["T1027"]),
    "adjusttokenprivileges": ("Elevation de privileges", ["T1134"]),
    "openscmanager": ("Manipulation des services", ["T1543.003"]),
    "deletefile": ("Effacement de fichier", ["T1070.004"]),
    "findfirstfile": ("Parcours du systeme de fichiers", ["T1083"]),
}

# APIs d'usage COURANT : presentes dans presque tout programme Windows, donc
# peu probantes seules. Les compter comme des indices faisait signaler
# GetProcAddress, IsDebuggerPresent ou NtQueryInformationProcess sur cmd.exe et
# notepad.exe, et en tirer des « hypotheses » MITRE (T1622, T1027...) sur des
# binaires de Microsoft. Elles restent LISTEES (un analyste veut les voir),
# mais ne fondent une hypothese MITRE que si le binaire presente par ailleurs
# au moins une API franchement offensive. (Un seuil de « comportements
# distincts » a ete essaye : cmd.exe en cumule six sans rien d'hostile.)
_COMMUNES = {
    "getprocaddress", "loadlibrary", "isdebuggerpresent",
    "ntqueryinformationprocess", "virtualprotect", "connect", "wsastartup",
    "deletefile", "findfirstfile", "createprocess", "shellexecute",
    "regsetvalueex", "regcreatekeyex", "getkeystate",
    "createtoolhelp32snapshot", "process32first", "cryptencrypt",
    "cryptgenkey", "winhttpsendrequest", "internetopenurl", "openscmanager",
    "adjusttokenprivileges",
}

# Suffixes d'API Windows : A (ANSI), W (Unicode), Ex et leurs combinaisons.
# La table est ecrite sans suffixe ; les tables d'imports reelles les portent
# presque toujours (CreateProcessW, RegSetValueExA, LoadLibraryExW...). Avec
# une egalite stricte sur le nom, la moitie de la table ne correspondait
# jamais a rien.
_SUFFIXES_API = ("exa", "exw", "ex", "a", "w")


def _chercher_import(nom: str):
    """Retrouve l'entree de _SUSPECT_IMPORTS pour un nom d'API, suffixe compris.

    -> (cle, (description, techniques)) ou None.
    """
    bas = nom.lower()
    candidats = [bas]
    for suffixe in _SUFFIXES_API:
        if bas.endswith(suffixe) and len(bas) > len(suffixe) + 3:
            candidats.append(bas[: -len(suffixe)])
    for c in candidats:
        if c in _SUSPECT_IMPORTS:
            return c, _SUSPECT_IMPORTS[c]
    return None


_REGISTRY_RE = re.compile(
    r"(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[\\A-Za-z0-9_\-. ]{4,120}", re.IGNORECASE
)
_PERSISTENCE_KEYS = (
    r"currentversion\\run", r"currentversion\\runonce",
    r"currentversion\\policies\\explorer\\run", r"winlogon\\shell",
    r"currentcontrolset\\services",
)
_STRING_RE = re.compile(rb"[\x20-\x7e]{6,200}")
# Chaines UTF-16LE : c'est l'encodage de la plupart des textes d'un programme
# Windows (URL, cles de registre, noms de domaine). Les ignorer revenait a ne
# voir que la partie ANSI d'un binaire, la moins interessante.
_STRING_RE_W = re.compile(rb"(?:[\x20-\x7e]\x00){6,200}")
# Fenetre de dissection, lue en tete de fichier. C'est la SEULE borne
# memoire du module ; elle ne provoque jamais de refus.
_MAX_SCAN_BYTES = config.DEEP_SCAN_WINDOW_BYTES


@dataclass
class StaticReport:
    path: str
    name: str
    sha256: str
    file_type: str
    is_pe: bool = False
    extracted_iocs: dict = field(default_factory=dict)
    registry_keys: list[str] = field(default_factory=list)
    persistence_hints: list[str] = field(default_factory=list)
    suspect_imports: list[dict] = field(default_factory=list)
    sections: list[dict] = field(default_factory=list)
    packed: bool = False
    pe_metadata: dict = field(default_factory=dict)
    mitre: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # Part du fichier reellement disséquée — jamais devinee par le lecteur
    scanned_bytes: int = 0
    total_bytes: int = 0

    def to_dict(self) -> dict:
        return {
            "file": self.name,
            "sha256": self.sha256,
            "file_type": self.file_type,
            "is_pe": self.is_pe,
            "extracted_iocs": self.extracted_iocs,
            "registry_keys": self.registry_keys[:25],
            "persistence_hints": self.persistence_hints,
            "suspect_imports": self.suspect_imports,
            "sections": self.sections,
            "packed": self.packed,
            "pe_metadata": self.pe_metadata,
            "mitre_hypotheses": sorted(set(self.mitre)),
            "warnings": self.warnings,
            "scanned_bytes": self.scanned_bytes,
            "total_bytes": self.total_bytes,
            "coverage_percent": (
                round(100.0 * self.scanned_bytes / self.total_bytes, 1)
                if self.total_bytes else 100.0),
            "executed": False,
            "analysis_note": (
                "Analyse strictement statique : le fichier n'a jamais ete execute "
                "ni decompresse. Les indices comportementaux sont des hypotheses, "
                "pas des preuves."
            ),
        }


def techniques_retenues(imports: dict, techniques_par_import: dict) -> list[str]:
    """Techniques MITRE qu'un jeu d'imports autorise a avancer (hypotheses).

    Aucune tant qu'il n'y a que des API courantes ; toutes (courantes
    comprises) des qu'une API franchement offensive est presente — c'est
    alors le contexte qui rend les courantes parlantes.
    """
    if not any(not i["common"] for i in imports.values()):
        return []
    return [t for f in imports for t in techniques_par_import[f]]


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def analyze(path_str: str) -> StaticReport:
    """Analyse statique complete d'un fichier.

    Aucun fichier n'est refuse pour sa taille. L'analyse charge en
    memoire une FENETRE en tete de fichier (config.DEEP_SCAN_WINDOW_BYTES)
    et le rapport indique exactement quelle part a ete couverte : un
    rapport partiel annonce est exploitable, un refus ne l'est pas.
    """
    path = _safe_path(path_str)
    taille = path.stat().st_size
    fp = fingerprint(str(path))

    report = StaticReport(
        path=str(path), name=path.name, sha256=fp.sha256,
        file_type=fp.detected_type, warnings=list(fp.warnings),
    )

    fenetre = config.DEEP_SCAN_WINDOW_BYTES
    with open(path, "rb") as fh:
        blob = fh.read(fenetre)

    # La couverture est une donnee du rapport, pas une note de bas de
    # page : un analyste doit savoir sur quelle part porte ce qu'il lit.
    report.scanned_bytes = len(blob)
    report.total_bytes = taille
    if taille > len(blob):
        from tools.file_analyzer import _human
        part = 100.0 * len(blob) / taille if taille else 100.0
        report.warnings.append(
            f"Dissection portant sur les {_human(len(blob))} premiers octets "
            f"sur {_human(taille)}, soit {part:.1f} % du fichier. "
            f"L'empreinte, elle, porte sur la totalite. "
            f"Fenetre reglable par DEEP_SCAN_WINDOW_MB."
        )

    # --- Chaines et IOC codes en dur ---------------------------------
    strings = [m.group(0).decode("ascii", "ignore") for m in _STRING_RE.finditer(blob)]
    strings += [m.group(0).decode("utf-16le", "ignore")
                for m in _STRING_RE_W.finditer(blob)]
    joined = "\n".join(strings)
    report.extracted_iocs = ioc_detector.extract_from_text(joined, limit=100)

    keys = sorted({m.group(0) for m in _REGISTRY_RE.finditer(joined)})
    report.registry_keys = keys[:50]
    for key in keys:
        low = key.lower()
        for pattern in _PERSISTENCE_KEYS:
            if re.search(pattern, low):
                report.persistence_hints.append(key)
                report.mitre.append("T1547.001")
                break

    # Une adresse ou une URL codee en dur evoque une communication ; un simple
    # nom de domaine ne l'evoque pas — tout binaire en contient
    # (go.microsoft.com, schemas.xmlsoap.org...). T1071 ne repose donc plus
    # sur les domaines seuls.
    if (report.extracted_iocs.get("ips")
            or any(not validators.is_allowlisted_domain(validators.hote_de(u))
                   for u in report.extracted_iocs.get("urls", []))):
        report.mitre.append("T1071")

    # --- Analyse PE ---------------------------------------------------
    if blob.startswith(b"MZ"):
        report.is_pe = True
        _analyze_pe(path, report)
    elif fp.entropy >= config.PE_ENTROPY_PACKED_THRESHOLD:
        report.packed = True
        report.mitre.append("T1027")

    return report


def _analyze_pe(path: Path, report: StaticReport) -> None:
    """Analyse du format PE. Degrade proprement si pefile est absent."""
    try:
        import pefile  # type: ignore
    except ImportError:
        report.warnings.append(
            "pefile non installe : imports et sections non analyses "
            "(pip install pefile)."
        )
        return

    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
        ])
    except Exception as exc:
        report.warnings.append(f"En-tete PE illisible : {type(exc).__name__}.")
        return

    try:
        # -- Imports sensibles
        seen: dict[str, dict] = {}
        techniques_par_import: dict[str, list[str]] = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = (entry.dll or b"").decode("ascii", "ignore")
            for imp in entry.imports or []:
                if not imp.name:
                    continue
                fname = imp.name.decode("ascii", "ignore")
                trouve = _chercher_import(fname)
                if trouve and fname not in seen:
                    cle, (note, techniques) = trouve
                    banale = cle in _COMMUNES
                    seen[fname] = {
                        "function": fname, "dll": dll,
                        "why": note + (" (API courante, peu probante seule)"
                                       if banale else ""),
                        "common": banale,
                    }
                    techniques_par_import[fname] = list(techniques)
        report.suspect_imports = sorted(seen.values(), key=lambda x: x["function"])

        # Hypotheses MITRE : voir _COMMUNES.
        retenues = techniques_retenues(seen, techniques_par_import)
        report.mitre.extend(retenues)
        if seen and not retenues:
            report.warnings.append(
                f"{len(seen)} API(s) courante(s) relevee(s), sans API "
                "franchement offensive : aucune hypothese MITRE n'en est tiree.")

        # -- Sections et entropie
        for section in pe.sections:
            raw = section.get_data()[:1024 * 512]
            ent = _entropy(raw)
            name = section.Name.decode("ascii", "ignore").rstrip("\x00")
            packed = ent >= config.PE_ENTROPY_PACKED_THRESHOLD
            report.sections.append({
                "name": name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": round(ent, 3),
                "packed": packed,
                "executable": bool(section.Characteristics & 0x20000000),
                "writable": bool(section.Characteristics & 0x80000000),
            })
            if packed:
                report.packed = True

        if report.packed:
            report.mitre.append("T1027.002")  # Software Packing
            report.warnings.append(
                "Au moins une section presente une entropie superieure a "
                f"{config.PE_ENTROPY_PACKED_THRESHOLD} : contenu vraisemblablement "
                "empaquete ou chiffre."
            )

        # Section a la fois inscriptible et executable : signature classique
        # de code qui se dechiffre en memoire.
        for s in report.sections:
            if s["executable"] and s["writable"]:
                report.warnings.append(
                    f"Section {s['name']} inscriptible ET executable : "
                    "indice de code auto-modifiant."
                )
                report.mitre.append("T1027")
                break

        # -- Metadonnees
        meta: dict = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "sections_count": len(report.sections),
            "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
        }
        try:
            ts = pe.FILE_HEADER.TimeDateStamp
            from datetime import datetime, timezone
            meta["compiled_at"] = datetime.fromtimestamp(
                ts, tz=timezone.utc).isoformat(timespec="seconds")
        except Exception:
            meta["compiled_at"] = None
        try:
            meta["imphash"] = pe.get_imphash()
        except Exception:
            pass
        report.pe_metadata = meta

    finally:
        try:
            pe.close()
        except Exception:
            pass


def behavioural_summary(report: StaticReport) -> str:
    """Restitution textuelle des indices, presentes comme hypotheses."""
    lines = [f"Analyse statique de {report.name} (SHA-256 {report.sha256[:16]}...)",
             f"  Type reel : {report.file_type}"]

    if report.packed:
        lines.append("  Empaquetage : entropie elevee detectee.")
    if report.suspect_imports:
        lines.append(f"  Imports sensibles ({len(report.suspect_imports)}) :")
        for imp in report.suspect_imports[:10]:
            lines.append(f"    {imp['function']:<28} {imp['why']}")
    if report.persistence_hints:
        lines.append("  Indices de persistance :")
        for key in report.persistence_hints[:5]:
            lines.append(f"    {key}")

    iocs = report.extracted_iocs
    if any(iocs.values()):
        lines.append(f"  IOC codes en dur : {ioc_detector.summarize_extraction(iocs)}")

    if report.mitre:
        lines.append(
            "  Hypotheses MITRE (priorite 3, a confirmer) : "
            + ", ".join(sorted(set(report.mitre)))
        )
    lines.append("  Le fichier n'a jamais ete execute.")
    return "\n".join(lines)
