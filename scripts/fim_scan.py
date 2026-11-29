"""Un passage de surveillance des fichiers, depuis le terminal.

    python scripts/fim_scan.py C:\\Users\\moi\\Downloads D:\\partage
    python scripts/fim_scan.py /tmp /etc --exclude "*/cache/*"

Le premier passage sur une racine etablit la reference SANS alerte ; les
suivants signalent les fichiers nouveaux, modifies ou supprimes qui comptent.
Les alertes rejoignent la file de triage (base partagee avec le tableau de
bord). Rien n'est envoye : seul le hash d'un changement a risque peut etre
interroge, selon le TLP de la politique (SOC_DEFAULT_TLP).

Pour une surveillance reguliere, definir SOC_FIM_PATHS et laisser le tableau
de bord tourner (SOC_FIM_INTERVAL_MINUTES, 60 par defaut).
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


async def main_async(racines: list[str]) -> int:
    from soc import fim
    from soc.store import get_store
    from soc.triage import runtime

    res = await fim.moniteur.scan_once(racines)
    if res.error:
        print(f"Aucun passage : {res.error}")
        return 1
    # Laisse le triage enrichir ce qui vient d'etre depose.
    for _ in range(120):
        if not get_store().list_alerts(statuses=("new", "enriching"), limit=1):
            break
        await asyncio.sleep(0.25)

    print(f"{res.scanned} fichiers parcourus en {res.duration_s} s "
          f"({res.rehashed} relus)")
    for r in res.baselined:
        print(f"  reference etablie : {r}  (aucune alerte, c'est voulu)")
    for r in res.missing_roots:
        print(f"  racine absente, ignoree : {r}")
    print(f"  + {res.added} nouveaux   ~ {res.modified} modifies   "
          f"- {res.deleted} supprimes   ({res.unreadable} illisibles)")
    if res.mass_modification:
        print("  !! MODIFICATION DE MASSE : possible rancongiciel")
    print(f"  {res.alerts} alerte(s) deposee(s)"
          + (f", {res.dropped_alerts} de moins importantes non deposees"
             if res.dropped_alerts else ""))
    for a in get_store().list_alerts(limit=10):
        if a.get("source") == "fim":
            print(f"    [{a['priority']:>5.1f}] {a['decision']:<22} {a['title'][:90]}")
    await runtime.arreter()
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("racines", nargs="+", help="dossiers a surveiller")
    p.add_argument("--exclude", action="append", default=[],
                   help="motif a ignorer (repetable), ex. \"*/cache/*\"")
    p.add_argument("--alert-on-baseline", action="store_true",
                   help="signaler aussi les fichiers a risque du premier passage")
    args = p.parse_args()
    if args.exclude:
        os.environ["SOC_FIM_EXCLUDE"] = ",".join(args.exclude)
    if args.alert_on_baseline:
        os.environ["SOC_FIM_ALERT_ON_BASELINE"] = "true"
    return asyncio.run(main_async([os.path.abspath(r) for r in args.racines]))


if __name__ == "__main__":
    sys.exit(main())
