#!/usr/bin/env python3
"""Demo de soutenance : attaque « externe » SIMULEE sur la victime du labo.

Des lignes de journal citant une adresse malveillante sont ecrites dans
l'auth.log de web01 ; aucune connexion n'est faite vers cette adresse.
L'attaque reelle (interne) est : docker exec attacker /attack.sh
    python scripts/demo_attack.py external
    python scripts/demo_attack.py reset      (OCTUPUS arrete)
"""
from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
API = "http://127.0.0.1:8420/api/v1"
JOURNAL = "/var/log/auth.log"
SOURCES = {"external": "50.16.16.211"}


def injecter(ip: str) -> None:
    for i in range(12):
        now = datetime.now(timezone.utc)  # heure des conteneurs
        ligne = (f"{now:%b} {now.day:>2} {now:%H:%M:%S} web01 sshd[1234]: "
                 f"Invalid user admin from {ip} port {4000 + i} ssh2\n")
        subprocess.run(["docker", "exec", "-i", "web01", "sh", "-c",
                        f"cat >> {JOURNAL}"], input=ligne.encode(), check=True)
        print(f"  {ligne.strip()}")
        time.sleep(0.5)


def lire(chemin: str) -> dict:
    with urllib.request.urlopen(API + chemin, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))


def file_triage() -> list[dict]:
    d = lire("/queue?view=all&limit=50")
    return d.get("alerts") or d.get("items") or []


def reset() -> int:
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", 8420)) == 0:
            print("Arreter OCTUPUS (Ctrl+C) avant le reset.")
            return 1
    dossier = RACINE / "cache" / f"demo-backup-{datetime.now():%Y%m%d-%H%M%S}"
    fichiers = [*(RACINE / "cache").glob("soc.db*"), RACINE / "reports" / "blocklist.txt"]
    for f in (f for f in fichiers if f.exists()):
        dossier.mkdir(exist_ok=True)
        try:
            shutil.move(str(f), str(dossier / f.name))
        except OSError:
            print(f"{f.name} est utilise : quitter Claude Desktop puis relancer.")
            return 1
        print(f"  deplace : {f.name} -> {dossier.name}")
    print("File de triage remise a zero (rien n'est supprime).")
    return 0


def main(argv: list[str]) -> int:
    mode = argv[1] if len(argv) > 1 else ""
    if mode == "reset":
        return reset()
    if mode not in SOURCES:
        print(__doc__)
        return 1
    ip = SOURCES[mode]
    try:
        avant = {a["id"] for a in file_triage()}
    except OSError:
        print("OCTUPUS ne repond pas. Lancer dans une autre fenetre : python dashboard/app.py")
        return 1
    print(f"Force brute SSH simulee depuis {ip} ({mode})")
    injecter(ip)
    print("Attente de Wazuh et OCTUPUS...")
    for _ in range(45):
        time.sleep(2)
        nouvelles = [a for a in file_triage()
                     if a["id"] not in avant and a.get("decision")]
        if nouvelles:
            for a in nouvelles:
                print(f"  OCTUPUS : priorite {a['priority']} -> {a['decision']} | {a['title']}")
            return 0
    print("Pas de nouvelle alerte (deja fusionnee ? faire un reset).")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
