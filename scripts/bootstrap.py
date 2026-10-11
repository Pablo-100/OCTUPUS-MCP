"""Telechargement initial des feeds locaux (niveau 1).

A executer une fois apres l'installation, puis periodiquement :

    python scripts/bootstrap.py
    python scripts/bootstrap.py --force      # retelecharge tout
    python scripts/bootstrap.py --check      # etat seul, sans reseau

Ces feeds rendent la solution operationnelle hors ligne et constituent le
socle du mode degrade. Ils sont volontairement exclus du depot Git
(repertoire data/ dans .gitignore) : ce sont des donnees tierces,
volumineuses et rafraichies frequemment.
"""
from __future__ import annotations

import argparse
import io
import re
import sys
import zipfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config  # noqa: E402

FEEDS = [
    {
        "name": "mitre_attack",
        "label": "MITRE ATT&CK Enterprise (bundle STIX)",
        "url": ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
                "master/enterprise-attack/enterprise-attack.json"),
        "path": config.FEED_FILES["mitre_attack"],
        "kind": "json",
        "attribution": "MITRE ATT&CK(r) — MITRE Corporation",
    },
    {
        "name": "feodo",
        "label": "Feodo Tracker (serveurs C2 de botnets)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "path": config.FEED_FILES["feodo"],
        "kind": "text",
        "attribution": "abuse.ch — usage non commercial",
    },
    {
        "name": "spamhaus_drop",
        "label": "Spamhaus DROP (plages compromises)",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "path": config.FEED_FILES["spamhaus_drop"],
        "kind": "text",
        "attribution": "Spamhaus Project",
    },
    {
        "name": "urlhaus",
        "label": "URLhaus (URLs malveillantes recentes)",
        "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "path": config.FEED_FILES["urlhaus"],
        "kind": "maybe_zip",
        "attribution": "abuse.ch — usage non commercial",
    },
    {
        "name": "malwarebazaar",
        "label": "MalwareBazaar (empreintes recentes)",
        "url": "https://bazaar.abuse.ch/export/csv/recent/",
        "path": config.FEED_FILES["malwarebazaar"],
        "kind": "maybe_zip",
        "attribution": "abuse.ch — usage non commercial",
    },
    {
        "name": "cisa_kev",
        "label": "CISA KEV (vulnerabilites activement exploitees)",
        "url": ("https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json"),
        "path": config.DATA_DIR / "cisa_kev.json",
        "kind": "json",
        "attribution": "CISA — domaine public",
    },
    {
        "name": "exploitdb",
        "label": "Exploit-DB (index des exploits publics)",
        "url": ("https://gitlab.com/exploit-database/exploitdb/-/raw/main/"
                "files_exploits.csv"),
        "path": config.DATA_DIR / "exploitdb.csv",
        "kind": "text",
        "attribution": "OffSec — Exploit Database",
    },
]

_MANUAL = [
    (
        "GeoLite2-City.mmdb",
        "Inscription gratuite requise sur maxmind.com, puis telechargement "
        "manuel de GeoLite2-City et copie du .mmdb dans data/. "
        "Enrichissement geographique optionnel : son absence ne bloque rien.",
    ),
]


def _human(n: int) -> str:
    for unit in ("o", "Ko", "Mo"):
        if n < 1024 or unit == "Mo":
            return f"{n:.1f} {unit}" if unit != "o" else f"{n} o"
        n /= 1024.0
    return f"{n:.1f} Mo"


# Plafond de telechargement : le plus gros feed (MITRE) fait ~55 Mo.
MAX_TELECHARGEMENT = 200 * 1024 * 1024


def _plausible(feed: dict, content: bytes) -> str | None:
    """Le contenu ressemble-t-il au flux attendu ? -> motif de refus, ou None.

    Un code HTTP 200 ne garantit pas que le corps soit le flux : un portail
    captif, une page d'erreur ou un defi anti-robot repondent 200 avec du
    HTML. L'ancien script ecrasait alors un feed sain par cette page, et le
    connecteur lisait un fichier sans une seule entree valide — donc
    repondait « absent de la liste » pour TOUT, silencieusement. Un feed ne
    remplace le precedent que s'il ressemble a ce qu'il doit etre.
    """
    debut = content[:400].lstrip().lower()
    if debut.startswith((b"<!doctype", b"<html", b"<?xml", b"<head", b"<body")):
        return "page HTML recue a la place du flux"

    nom = feed["name"]
    bas = content.lower()
    if nom == "feodo":
        if b"dst_ip" not in bas and not re.search(rb"\d+\.\d+\.\d+\.\d+", content):
            return "ni en-tete ni adresse : ce n'est pas le flux Feodo"
    elif nom == "spamhaus_drop":
        if not re.search(rb"^\s*\d+\.\d+\.\d+\.\d+/\d+", content, re.M):
            return "aucune plage reseau : ce n'est pas le flux Spamhaus DROP"
    elif nom == "urlhaus":
        if b"http" not in bas:
            return "aucune URL : ce n'est pas le flux URLhaus"
    elif nom == "malwarebazaar":
        if b"sha256" not in bas:
            return "aucune empreinte SHA-256 : ce n'est pas le flux MalwareBazaar"
    elif nom == "exploitdb":
        if b"codes" not in bas.split(b"\n", 1)[0]:
            return "colonne « codes » absente : ce n'est pas l'index Exploit-DB"
    return None


def _structure_json(feed: dict, document) -> str | None:
    if feed["name"] == "cisa_kev" and not isinstance(
            (document or {}).get("vulnerabilities"), list):
        return "champ « vulnerabilities » absent : ce n'est pas le catalogue KEV"
    if feed["name"] == "mitre_attack" and not isinstance(
            (document or {}).get("objects"), list):
        return "champ « objects » absent : ce n'est pas un bundle STIX"
    return None


def _download(feed: dict, *, timeout: int = 90) -> tuple[bool, str]:
    """Telecharge un feed. Retourne (succes, message)."""
    try:
        import requests
    except ImportError:
        return False, "requests non installe (pip install -r requirements.txt)"

    try:
        resp = requests.get(
            feed["url"],
            headers={"User-Agent": config.USER_AGENT},
            timeout=timeout,
            verify=True,          # contrainte absolue n.2 — jamais False
            allow_redirects=True,
            stream=True,
        )
        if resp.status_code != 200:
            return False, f"HTTP {resp.status_code}"
        morceaux, total = [], 0
        for bloc in resp.iter_content(1024 * 1024):
            total += len(bloc)
            if total > MAX_TELECHARGEMENT:
                return False, "flux anormalement volumineux, abandonne"
            morceaux.append(bloc)
        content = b"".join(morceaux)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"

    if not content:
        return False, "reponse vide"

    # Certains feeds abuse.ch sont servis en archive ZIP
    if feed["kind"] == "maybe_zip" and content[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
                if not names:
                    return False, "archive sans fichier CSV"
                content = zf.read(names[0])
        except zipfile.BadZipFile:
            return False, "archive illisible"

    if feed["kind"] == "json":
        import json
        try:
            document = json.loads(content.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return False, "JSON invalide"
        motif = _structure_json(feed, document)
        if motif:
            return False, motif
    else:
        motif = _plausible(feed, content)
        if motif:
            return False, motif

    path: Path = feed["path"]
    # Un feed qui fond de 90 % d'un coup est suspect : on garde le precedent.
    # (Feodo est exempt : sa liste peut legitimement etre presque vide.)
    if (feed["name"] != "feodo" and path.exists()
            and path.stat().st_size > 100_000
            and len(content) < path.stat().st_size * 0.1):
        return False, (f"nouveau flux {_human(len(content))} contre "
                       f"{_human(path.stat().st_size)} en place : ancien conserve")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(content)
    tmp.replace(path)
    return True, _human(len(content))


def check() -> int:
    """Affiche l'etat des feeds sans rien telecharger."""
    print("\n  Etat des feeds locaux")
    print("  " + "-" * 62)
    missing = 0
    for feed in FEEDS:
        path: Path = feed["path"]
        if path.exists() and path.stat().st_size > 0:
            age = (datetime.now().timestamp() - path.stat().st_mtime) / 86400
            flag = "PERIME" if age > 7 else "ok"
            print(f"  [{flag:^6}] {feed['name']:<16} "
                  f"{_human(path.stat().st_size):>10}  {age:5.1f} j")
        else:
            missing += 1
            print(f"  [{'ABSENT':^6}] {feed['name']:<16} {'-':>10}")
    print("  " + "-" * 62)
    for name, note in _MANUAL:
        path = config.DATA_DIR / name
        state = "ok" if path.exists() else "optionnel, absent"
        print(f"  [{state:^6}] {name}")
    print()
    return missing


def run(force: bool = False) -> int:
    print(f"\n  Initialisation des feeds — {config.DATA_DIR}\n")
    failures = 0

    for feed in FEEDS:
        path: Path = feed["path"]
        if path.exists() and path.stat().st_size > 0 and not force:
            age = (datetime.now().timestamp() - path.stat().st_mtime) / 86400
            if age < 1:
                print(f"  [ ignore ] {feed['label']} — a jour ({age * 24:.0f} h)")
                continue

        print(f"  [  ...   ] {feed['label']}", end="\r")
        ok, detail = _download(feed)
        if ok:
            print(f"  [   ok   ] {feed['label']:<48} {detail}")
        else:
            failures += 1
            print(f"  [ ECHEC  ] {feed['label']:<48} {detail}")

    print("\n  Telechargements manuels :")
    for name, note in _MANUAL:
        print(f"    - {name} : {note}")

    print("\n  Attributions a conserver dans le rapport :")
    for feed in FEEDS:
        print(f"    - {feed['label']} : {feed['attribution']}")

    if failures:
        print(f"\n  {failures} feed(s) en echec. La solution reste utilisable : "
              "les sources manquantes seront simplement signalees indisponibles.\n")
    else:
        print("\n  Tous les feeds sont en place.\n")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Initialisation des feeds locaux.")
    parser.add_argument("--force", action="store_true",
                        help="retelecharge meme si le fichier est recent")
    parser.add_argument("--check", action="store_true",
                        help="affiche l'etat sans telecharger")
    args = parser.parse_args()

    if args.check:
        return 0 if check() == 0 else 1
    return 0 if run(force=args.force) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
