"""Alimente un service OCTUPUS avec un flux d'alertes realistes.

Sert a la demonstration et a la mise au point quand aucun SIEM n'est a portee :
les alertes sont au format Wazuh, celles qui declenchent le triage utilisent
des indicateurs REELS tires des feeds locaux (donc verifiables hors ligne).

    python scripts/soc_demo.py                       # service local, port 8420
    python scripts/soc_demo.py --url https://octupus.soc.example:8420 --token ...
    python scripts/soc_demo.py --tlp AMBER           # rien ne sort du poste

Le scenario montre, dans l'ordre : un C2 actif (escalade + blocage propose),
un resolveur public (bruit), une alerte purement interne (aucune requete),
une alerte rejouee puis repetee (idempotence, fusion), un fichier malveillant
connu, et une alerte grave dont l'indicateur est une adresse propre.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _feodo_actifs(n: int) -> list[tuple[str, str]]:
    from tools.feeds import FEODO
    index = FEODO.get() or {}
    actifs = [(ip, h.get("malware", "")) for ip, h in index.items()
              if str(h.get("status", "")).lower() == "online"]
    return actifs[:n]


def _bazaar_hash() -> tuple[str, str] | None:
    from tools.feeds import BAZAAR_CSV
    index = BAZAAR_CSV.get() or {}
    for h, fiche in index.items():
        if len(h) == 64:
            return h, fiche.get("signature", "")
    return None


def alerte_wazuh(ident: str, regle: str, niveau: int, description: str,
                 groupes: list[str], agent: str, ip_agent: str,
                 data: dict | None = None, full_log: str = "",
                 syscheck: dict | None = None) -> dict:
    a = {
        "timestamp": "2026-11-06T10:00:00.000+0000",
        "rule": {"level": niveau, "id": regle, "description": description,
                 "groups": groupes},
        "agent": {"id": "001", "name": agent, "ip": ip_agent},
        "manager": {"name": "wazuh"}, "id": ident,
        "full_log": full_log, "data": data or {},
    }
    if syscheck:
        a["syscheck"] = syscheck
    return a


def scenario() -> list[tuple[str, dict]]:
    c2 = _feodo_actifs(2)
    sorties: list[tuple[str, dict]] = []

    if c2:
        ip, famille = c2[0]
        sorties.append((f"C2 actif ({famille or 'famille inconnue'})", alerte_wazuh(
            "demo.1", "92650", 12, "Connexion sortante vers un serveur de commande et controle",
            ["firewall", "attack"], "pc-compta-04", "10.20.0.44",
            {"dstip": ip, "srcip": "10.20.0.44", "dstport": "443"},
            f"ACCEPT TCP 10.20.0.44:51234 -> {ip}:443")))
        sorties.append(("meme alerte rejouee (idempotence)", sorties[-1][1]))
        sorties.append(("alerte identique, autre identifiant (fusion)", alerte_wazuh(
            "demo.1b", "92650", 12, "Connexion sortante vers un serveur de commande et controle",
            ["firewall", "attack"], "pc-compta-04", "10.20.0.44",
            {"dstip": ip, "srcip": "10.20.0.44", "dstport": "443"},
            f"ACCEPT TCP 10.20.0.44:51235 -> {ip}:443")))
    if len(c2) > 1:
        ip2, fam2 = c2[1]
        sorties.append((f"second C2 ({fam2 or '?'}) sur un serveur critique", alerte_wazuh(
            "demo.2", "92651", 9, "Trafic sortant inhabituel", ["firewall"],
            "dc01", "10.20.0.10", {"dstip": ip2}, f"DENY TCP 10.20.0.10 -> {ip2}:8080")))

    sorties.append(("resolveur public : bruit", alerte_wazuh(
        "demo.3", "5710", 3, "sshd: tentative de connexion refusee",
        ["syslog", "sshd", "authentication_failed"], "vpn01", "10.20.0.2",
        {"srcip": "8.8.8.8"}, "Failed password for invalid user admin from 8.8.8.8")))
    sorties.append(("alerte purement interne : aucune requete externe", alerte_wazuh(
        "demo.4", "60122", 5, "Echec d'authentification Windows",
        ["windows", "authentication_failed"], "pc-rh-01", "10.20.0.60",
        {"srcip": "192.168.1.77"}, "logon failure from 192.168.1.77")))

    h = _bazaar_hash()
    if h:
        sha, famille = h
        sorties.append((f"fichier malveillant connu ({famille or '?'})", alerte_wazuh(
            "demo.5", "554", 7, "Fichier ajoute au systeme", ["syscheck"],
            "pc-dev-09", "10.20.0.91", {}, "",
            {"path": "C:\\Users\\dev\\Downloads\\facture.exe", "sha256_after": sha})))

    sorties.append(("regle grave, indicateur propre", alerte_wazuh(
        "demo.6", "31151", 10, "Multiple web server 400 error codes from same source ip",
        ["web", "accesslog", "attack"], "web01", "10.20.0.5",
        {"srcip": "1.1.1.1"}, '1.1.1.1 - - "GET /wp-login.php" 404')))
    return sorties


def poster(base: str, token: str, alerte: dict, attente: int) -> tuple[int, dict]:
    requete = urllib.request.Request(
        f"{base.rstrip('/')}/api/v1/alerts?wait={attente}",
        data=json.dumps(alerte).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(requete, timeout=attente + 15) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--url", default="http://127.0.0.1:8420")
    p.add_argument("--token", default="")
    p.add_argument("--tlp", choices=["CLEAR", "GREEN", "AMBER", "RED"], default="")
    p.add_argument("--wait", type=int, default=30)
    args = p.parse_args()

    plan = scenario()
    if not plan:
        print("Aucun feed local : lancer d'abord  python scripts/bootstrap.py")
        return 1
    print(f"{len(plan)} alertes vers {args.url}\n")
    for libelle, alerte in plan:
        if args.tlp:
            alerte = dict(alerte, tlp=args.tlp)
        code, rep = poster(args.url, args.token, alerte, args.wait)
        doc = rep.get("alert") or {}
        if rep.get("duplicate"):
            etat = "doublon ignore"
        elif rep.get("merged"):
            etat = f"fusionnee dans {rep['id']}"
        elif rep.get("error"):
            etat = f"ERREUR {rep['error']}"
        else:
            etat = (f"priorite {doc.get('priority', '?'):>5} -> "
                    f"{doc.get('decision', '?')} ({doc.get('status', '?')})")
        print(f"  [{code}] {libelle:<52} {etat}")
    print(f"\nOuvrir {args.url}/#triage")
    return 0


if __name__ == "__main__":
    sys.exit(main())
