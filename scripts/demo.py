"""Demonstration en terminal, sans passer par MCP.

Sert a la mise au point et a la soutenance : le meme pipeline que celui
appele par Claude Desktop, mais avec une sortie lisible a l'ecran.

    python scripts/demo.py 8.8.8.8
    python scripts/demo.py 1.1.1.1 --tlp AMBER
    python scripts/demo.py --inventory
    python scripts/demo.py --self-test
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import pipeline, source_manager, validators  # noqa: E402
from core.http_client import client  # noqa: E402
from core.rate_limiter import limiter  # noqa: E402
from tools import mitre  # noqa: E402

# Jeu de reference. Les known-good sont figes ; le known-bad est tire du
# feed Feodo telecharge localement, ce qui rend le test verifiable HORS
# LIGNE et sans aucune cle API. Une empreinte EICAR ne conviendrait pas :
# ce n'est pas un malware, et aucune base de renseignement ne la
# repertorie comme tel.
SELF_TEST_STATIC = [
    ("8.8.8.8", "known-good", "< 20", "resolveur public Google"),
    ("1.1.1.1", "known-good", "< 20", "resolveur public Cloudflare"),
    ("google.com", "known-good", "< 20", "domaine majeur"),
    ("104.16.1.1", "piege", "< 40", "plage CDN Cloudflare partagee"),
]


def _known_bad_from_feed() -> list[tuple]:
    """Tire un serveur de commande et controle ACTIF du feed Feodo local.

    Le choix d'une entree « online » n'est pas un arrangement : une entree
    « offline » depuis plusieurs mois DOIT obtenir un score faible. Avec
    une demi-vie de 3 jours pour les adresses IP, une observation vieille
    de six mois est ramenee a zero — et c'est le comportement correct,
    puisque l'adresse a tres probablement ete reattribuee depuis.
    """
    from tools.feeds import FEODO

    index = FEODO.get()
    if not index:
        return []

    actifs = [(ip, h) for ip, h in index.items()
              if str(h.get("status", "")).lower() == "online"]
    if not actifs:
        return []

    ip, hit = actifs[0]
    famille = hit.get("malware", "famille inconnue")
    return [(ip, "known-bad", "> 70", f"C2 Feodo actif — {famille}")]


def _self_test_set() -> list[tuple]:
    return _known_bad_from_feed() + SELF_TEST_STATIC


async def analyze_one(value: str, tlp: str | None, verbose: bool) -> int:
    try:
        analysis = await pipeline.analyze_ioc(value, tlp=tlp)
    except validators.SSRFBlocked as exc:
        print(f"\n  REFUS — garde SSRF (REQ-S-05)\n  {exc}\n")
        return 2
    except validators.ValidationError as exc:
        print(f"\n  ENTREE INVALIDE\n  {exc}\n")
        return 2

    print()
    print(pipeline.render_text(analysis))
    print()

    if verbose:
        coll = analysis.__dict__.get("_collection", {})
        print(f"  Niveaux interroges : {', '.join(coll.get('levels_used', [])) or 'aucun'}")
        if coll.get("stopped_early"):
            print("  Arret anticipe : verdict etabli avant les sources a quota.")
        snapshot = {k: v for k, v in limiter.snapshot().items() if v["used_today"]}
        if snapshot:
            print("  Quotas consommes aujourd'hui :")
            for name, info in sorted(snapshot.items()):
                cap = info["daily_limit"] or "illimite"
                print(f"    {name:<22} {info['used_today']} / {cap}")
        print()
    return 0


async def self_test() -> int:
    print("\n  Jeu de reference — verification du scoring\n")
    print(f"  {'indicateur':<48} {'attendu':<10} {'obtenu':>7}  resultat")
    print("  " + "-" * 82)

    jeu = _self_test_set()
    if not any(k == "known-bad" for _, k, _, _ in jeu):
        print("  Feed Feodo absent : aucun known-bad verifiable hors ligne.")
        print("  Lancer d'abord : python scripts/bootstrap.py\n")

    failures = 0
    for value, kind, expectation, label in jeu:
        try:
            analysis = await pipeline.analyze_ioc(value)
        except Exception as exc:
            print(f"  {value[:46]:<48} {expectation:<10} {'ERREUR':>7}  {exc}")
            failures += 1
            continue

        score = analysis.score
        if kind == "known-bad":
            passed = score > 70
        elif kind == "known-good":
            passed = score < 20
        else:
            passed = score < 40

        verdict = "OK" if passed else "ECHEC"
        if not passed:
            failures += 1
        shown = value if len(value) <= 46 else value[:43] + "..."
        print(f"  {shown:<48} {expectation:<10} {score:>7.1f}  {verdict}  ({label})")

    print("  " + "-" * 82)
    if failures:
        print(f"\n  {failures} ecart(s). Sans cle API ni feed telecharge, les "
              "known-bad ne peuvent pas etre confirmes : lancer "
              "scripts/bootstrap.py.\n")
    else:
        print("\n  Jeu de reference conforme.\n")
    return failures


def inventory() -> None:
    print("\n  Inventaire des sources\n")
    print(f"  {'source':<22} {'niveau':<12} {'poids':>5}  {'cle':<5} {'prete':<6} types")
    print("  " + "-" * 92)
    for s in source_manager.source_inventory():
        print(f"  {s['name']:<22} {s['level'].lower():<12} {s['weight']:>5}  "
              f"{'oui' if s['requires_key'] else 'non':<5} "
              f"{'oui' if s['configured'] else 'NON':<6} "
              f"{', '.join(s['supports'])}")
    print("  " + "-" * 92)
    status = mitre.status()
    print(f"\n  Bundle MITRE : {'present' if status['bundle_available'] else 'ABSENT'}"
          f" ({status['techniques_indexed']} techniques indexees)\n")


async def amain() -> int:
    parser = argparse.ArgumentParser(description="Demonstration hors MCP.")
    parser.add_argument("ioc", nargs="?", help="indicateur a analyser")
    parser.add_argument("--tlp", default=None, choices=["CLEAR", "GREEN", "AMBER", "RED"])
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    try:
        if args.inventory:
            inventory()
            return 0
        if args.self_test:
            return await self_test()
        if not args.ioc:
            parser.print_help()
            return 1
        return await analyze_one(args.ioc, args.tlp, not args.quiet)
    finally:
        await client.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(amain()))
