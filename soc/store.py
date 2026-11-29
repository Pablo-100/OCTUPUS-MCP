"""Memoire du SOC — alertes, indicateurs, verdicts, actions, audit.

Le moteur d'enrichissement n'avait aucune memoire : la session vivait en RAM
et disparaissait au redemarrage. Un analyste, lui, travaille dans la duree :
« deja vu ? », « qui l'a ferme, et pourquoi ? », « cette adresse est-elle un
faux positif connu chez nous ? ». Ce module le permet, sous les memes regles
de confidentialite que le reste du projet.

Confidentialite
---------------
  * une ligne classifiee TLP:AMBER ou TLP:RED est CHIFFREE (meme cle que le
    cache et le journal — une seule cle a proteger) ; seuls l'identifiant,
    l'horodatage, l'etat et le niveau restent lisibles, de quoi trier et
    purger, rien de plus ;
  * les indicateurs sont retrouves par un condensat a cle (HMAC), jamais par
    leur valeur : la base ne revele pas, hors de la cle, ce qui a ete vu ;
  * la retention suit celle du cache (config.CACHE_RETENTION_DAYS).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import config
from cache.database import derived_key, get_fernet
from core.tlp import TLPLevel
from soc import settings

log = logging.getLogger("threat_intel.soc.store")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id           TEXT PRIMARY KEY,
    source       TEXT NOT NULL,
    external_id  TEXT,
    fingerprint  TEXT,
    received_at  REAL NOT NULL,
    updated_at   REAL NOT NULL,
    status       TEXT NOT NULL,
    priority     REAL NOT NULL DEFAULT 0,
    decision     TEXT NOT NULL DEFAULT '',
    tlp          TEXT NOT NULL,
    owner        TEXT NOT NULL DEFAULT '',
    enc          INTEGER NOT NULL DEFAULT 0,
    doc          TEXT NOT NULL,
    UNIQUE (source, external_id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_queue ON alerts(status, priority DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_fp    ON alerts(fingerprint, received_at);
CREATE INDEX IF NOT EXISTS idx_alerts_at    ON alerts(received_at);

CREATE TABLE IF NOT EXISTS iocs (
    hash        TEXT PRIMARY KEY,
    type        TEXT NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    seen_count  INTEGER NOT NULL DEFAULT 1,
    last_score  REAL,
    last_band   TEXT,
    verdict     TEXT NOT NULL DEFAULT '',
    listing     TEXT NOT NULL DEFAULT '',
    enc         INTEGER NOT NULL DEFAULT 0,
    doc         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iocs_listing ON iocs(listing);

CREATE TABLE IF NOT EXISTS alert_iocs (
    alert_id  TEXT NOT NULL,
    ioc_hash  TEXT NOT NULL,
    PRIMARY KEY (alert_id, ioc_hash)
);
CREATE INDEX IF NOT EXISTS idx_alert_iocs ON alert_iocs(ioc_hash);

CREATE TABLE IF NOT EXISTS actions (
    id          TEXT PRIMARY KEY,
    alert_id    TEXT NOT NULL,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL,
    proposed_at REAL NOT NULL,
    decided_at  REAL,
    decided_by  TEXT NOT NULL DEFAULT '',
    enc         INTEGER NOT NULL DEFAULT 0,
    doc         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_alert ON actions(alert_id);

CREATE TABLE IF NOT EXISTS fim_files (
    path_hash   TEXT PRIMARY KEY,
    root_hash   TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime_ns    INTEGER NOT NULL,
    content_tag TEXT NOT NULL,
    seen_gen    INTEGER NOT NULL,
    doc         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fim_root ON fim_files(root_hash, seen_gen);

-- `generation` compte les passages sur la racine. L'horloge ne convient pas :
-- sous Windows deux passages rapproches tombent dans le meme tic (~15 ms), et
-- « non revu depuis le debut du passage » devient faux.
CREATE TABLE IF NOT EXISTS fim_roots (
    root_hash    TEXT PRIMARY KEY,
    baselined    INTEGER NOT NULL DEFAULT 0,
    generation   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      REAL NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);
"""

STATUTS_OUVERTS = ("new", "enriching", "triaged", "in_progress")
VERDICTS_IOC = ("false_positive", "confirmed", "benign", "")
LISTES = ("allow", "watch")


# ---------------------------------------------------------------------
# Chiffrement des lignes sensibles
# ---------------------------------------------------------------------
def _sceller(obj: Any, restreint: bool) -> tuple[int, str]:
    texte = json.dumps(obj, ensure_ascii=False, default=str)
    if restreint:
        return 1, get_fernet().encrypt(texte.encode("utf-8")).decode("ascii")
    return 0, texte


def _ouvrir(enc: int, texte: str) -> Any | None:
    try:
        if enc:
            texte = get_fernet().decrypt(texte.encode("ascii")).decode("utf-8")
        return json.loads(texte)
    except Exception:
        return None          # cle changee ou ligne corrompue : on ignore


def ioc_hash(valeur: str) -> str:
    """Condensat a cle d'un indicateur — voir cache.database.derived_key."""
    return hmac.new(derived_key("soc-ioc-id/v1"), valeur.strip().lower().encode(),
                    hashlib.sha256).hexdigest()


def empreinte_alerte(*elements: str) -> str:
    return hmac.new(derived_key("soc-alert-fp/v1"),
                    "|".join(elements).lower().encode(),
                    hashlib.sha256).hexdigest()


def _restreint(tlp: str) -> bool:
    # Niveau illisible : traite comme RED, jamais comme CLEAR.
    return TLPLevel.parse_prudent(tlp).restricted


# ---------------------------------------------------------------------
class Store:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._verrou = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), timeout=10.0,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._verrou:
            self._conn.close()

    def _exec(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._verrou:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def _all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._verrou:
            return self._conn.execute(sql, params).fetchall()

    # -- alertes -------------------------------------------------------
    @staticmethod
    def _doc_alerte(row: sqlite3.Row) -> dict | None:
        doc = _ouvrir(row["enc"], row["doc"])
        if doc is None:
            return None
        # Les colonnes font foi pour l'etat : elles sont ce que les requetes
        # filtrent et trient, le document n'en est qu'un reflet.
        doc.update(id=row["id"], status=row["status"], priority=row["priority"],
                   decision=row["decision"], tlp=row["tlp"], owner=row["owner"],
                   received_at=row["received_at"], updated_at=row["updated_at"])
        return doc

    def create_alert(self, doc: dict) -> str:
        """Insere une alerte. Retourne son identifiant."""
        alert_id = doc.get("id") or uuid.uuid4().hex[:16]
        doc["id"] = alert_id
        now = time.time()
        tlp = doc.get("tlp", "TLP:CLEAR")
        enc, texte = _sceller(doc, _restreint(tlp))
        self._exec(
            "INSERT INTO alerts (id, source, external_id, fingerprint, "
            "received_at, updated_at, status, priority, decision, tlp, owner, "
            "enc, doc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (alert_id, doc.get("source", "api"), doc.get("external_id"),
             doc.get("fingerprint"), now, now, doc.get("status", "new"),
             float(doc.get("priority", 0)), doc.get("decision", ""), tlp,
             doc.get("owner", ""), enc, texte))
        return alert_id

    def save_alert(self, doc: dict) -> None:
        """Reecrit une alerte (document + colonnes d'etat)."""
        tlp = doc.get("tlp", "TLP:CLEAR")
        enc, texte = _sceller(doc, _restreint(tlp))
        self._exec(
            "UPDATE alerts SET updated_at=?, status=?, priority=?, decision=?, "
            "tlp=?, owner=?, enc=?, doc=? WHERE id=?",
            (time.time(), doc.get("status", "new"), float(doc.get("priority", 0)),
             doc.get("decision", ""), tlp, doc.get("owner", ""), enc, texte,
             doc["id"]))

    def get_alert(self, alert_id: str) -> dict | None:
        rows = self._all("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return self._doc_alerte(rows[0]) if rows else None

    def find_by_external(self, source: str, external_id: str) -> dict | None:
        if not external_id:
            return None
        rows = self._all("SELECT * FROM alerts WHERE source=? AND external_id=?",
                         (source, external_id))
        return self._doc_alerte(rows[0]) if rows else None

    def find_open_by_fingerprint(self, fingerprint: str, since: float) -> dict | None:
        marques = ",".join("?" * len(STATUTS_OUVERTS))
        rows = self._all(
            f"SELECT * FROM alerts WHERE fingerprint=? AND received_at>=? "
            f"AND status IN ({marques}) ORDER BY received_at DESC LIMIT 1",
            (fingerprint, since, *STATUTS_OUVERTS))
        return self._doc_alerte(rows[0]) if rows else None

    def list_alerts(self, *, statuses: tuple[str, ...] | None = None,
                    min_priority: float = 0.0, since: float | None = None,
                    limit: int = 200) -> list[dict]:
        clauses, params = ["priority>=?"], [min_priority]
        if statuses:
            clauses.append(f"status IN ({','.join('?' * len(statuses))})")
            params += list(statuses)
        if since is not None:
            clauses.append("received_at>=?")
            params.append(since)
        rows = self._all(
            f"SELECT * FROM alerts WHERE {' AND '.join(clauses)} "
            f"ORDER BY priority DESC, received_at DESC LIMIT ?",
            (*params, int(limit)))
        return [d for d in (self._doc_alerte(r) for r in rows) if d is not None]

    def link_iocs(self, alert_id: str, values: list[str]) -> None:
        with self._verrou:
            self._conn.executemany(
                "INSERT OR IGNORE INTO alert_iocs (alert_id, ioc_hash) VALUES (?,?)",
                [(alert_id, ioc_hash(v)) for v in values])
            self._conn.commit()

    def alerts_sharing_ioc(self, value: str, *, exclude: str = "",
                           limit: int = 20) -> list[dict]:
        """Autres alertes ayant cet indicateur : « deja vu ? »."""
        rows = self._all(
            "SELECT a.* FROM alerts a JOIN alert_iocs i ON i.alert_id=a.id "
            "WHERE i.ioc_hash=? AND a.id<>? ORDER BY a.received_at DESC LIMIT ?",
            (ioc_hash(value), exclude, limit))
        return [d for d in (self._doc_alerte(r) for r in rows) if d is not None]

    # -- indicateurs : memoire, verdicts, listes -----------------------
    def _row_ioc(self, row: sqlite3.Row) -> dict | None:
        doc = _ouvrir(row["enc"], row["doc"])
        if doc is None:
            return None
        doc.update(hash=row["hash"], type=row["type"], first_seen=row["first_seen"],
                   last_seen=row["last_seen"], seen_count=row["seen_count"],
                   last_score=row["last_score"], last_band=row["last_band"],
                   verdict=row["verdict"], listing=row["listing"])
        return doc

    def get_ioc(self, value: str) -> dict | None:
        rows = self._all("SELECT * FROM iocs WHERE hash=?", (ioc_hash(value),))
        return self._row_ioc(rows[0]) if rows else None

    def remember_ioc(self, value: str, ioc_type: str, tlp: str, *,
                     score: float | None = None, band: str | None = None,
                     summary: dict | None = None) -> dict:
        """Note qu'un indicateur vient d'etre vu (et son dernier verdict)."""
        h, now = ioc_hash(value), time.time()
        with self._verrou:
            rows = self._conn.execute(
                "SELECT * FROM iocs WHERE hash=?", (h,)).fetchall()
            if rows:
                existant = self._row_ioc(rows[0]) or {}
                # Une classification ne se dilue pas : le niveau le plus
                # strict jamais vu pour cet indicateur est conserve.
                tlp = TLPLevel.strictest(
                    TLPLevel.parse_prudent(tlp),
                    TLPLevel.parse_prudent(existant.get("tlp", "CLEAR"))).value
                doc = {k: existant.get(k) for k in ("value", "tlp", "reason",
                                                    "verdict_by", "verdict_at",
                                                    "listing_by", "listing_at",
                                                    "summary")}
                doc.update(value=value, tlp=tlp)
                if summary is not None:
                    doc["summary"] = summary
                enc, texte = _sceller(doc, _restreint(tlp))
                self._conn.execute(
                    "UPDATE iocs SET last_seen=?, seen_count=seen_count+1, "
                    "last_score=COALESCE(?, last_score), "
                    "last_band=COALESCE(?, last_band), enc=?, doc=? WHERE hash=?",
                    (now, score, band, enc, texte, h))
            else:
                nouveau = {"value": value, "tlp": tlp}
                if summary is not None:
                    nouveau["summary"] = summary
                enc, texte = _sceller(nouveau, _restreint(tlp))
                self._conn.execute(
                    "INSERT INTO iocs (hash, type, first_seen, last_seen, seen_count, "
                    "last_score, last_band, enc, doc) VALUES (?,?,?,?,1,?,?,?,?)",
                    (h, ioc_type, now, now, score, band, enc, texte))
            self._conn.commit()
        return self.get_ioc(value) or {}

    def _maj_ioc(self, value: str, ioc_type: str, tlp: str, **champs) -> None:
        h = ioc_hash(value)
        with self._verrou:
            ligne = self._conn.execute(
                "SELECT * FROM iocs WHERE hash=?", (h,)).fetchone()
            if ligne is None:
                # Se prononcer sur un indicateur jamais vu le cree, sans
                # compter ce geste comme une observation.
                now = time.time()
                enc0, texte0 = _sceller({"value": value, "tlp": tlp},
                                        _restreint(tlp))
                self._conn.execute(
                    "INSERT INTO iocs (hash, type, first_seen, last_seen, "
                    "seen_count, enc, doc) VALUES (?,?,?,?,0,?,?)",
                    (h, ioc_type, now, now, enc0, texte0))
                ligne = self._conn.execute(
                    "SELECT * FROM iocs WHERE hash=?", (h,)).fetchone()
            doc = _ouvrir(ligne["enc"], ligne["doc"]) or {}
            colonnes = {k: champs.pop(k) for k in ("verdict", "listing")
                        if k in champs}
            doc.update(champs)
            restreint = _restreint(doc.get("tlp", tlp))
            enc, texte = _sceller(doc, restreint)
            sets = ["enc=?", "doc=?"] + [f"{c}=?" for c in colonnes]
            self._conn.execute(
                f"UPDATE iocs SET {', '.join(sets)} WHERE hash=?",
                (enc, texte, *colonnes.values(), h))
            self._conn.commit()

    def set_verdict(self, value: str, ioc_type: str, tlp: str, verdict: str,
                    by: str, reason: str = "") -> None:
        if verdict not in VERDICTS_IOC:
            raise ValueError(f"verdict inconnu : {verdict!r}")
        self._maj_ioc(value, ioc_type, tlp, verdict=verdict, verdict_by=by,
                      verdict_at=time.time(), reason=reason)

    def set_listing(self, value: str, ioc_type: str, tlp: str, kind: str,
                    by: str, reason: str = "") -> None:
        if kind not in (*LISTES, ""):
            raise ValueError(f"liste inconnue : {kind!r}")
        self._maj_ioc(value, ioc_type, tlp, listing=kind, listing_by=by,
                      listing_at=time.time(), reason=reason)

    def list_listing(self, kind: str) -> list[dict]:
        rows = self._all("SELECT * FROM iocs WHERE listing=? ORDER BY last_seen DESC",
                         (kind,))
        return [d for d in (self._row_ioc(r) for r in rows) if d is not None]

    # -- actions de reponse proposees ----------------------------------
    def add_action(self, alert_id: str, kind: str, doc: dict, tlp: str) -> str:
        action_id = uuid.uuid4().hex[:12]
        doc = dict(doc, id=action_id, alert_id=alert_id, kind=kind, tlp=tlp)
        enc, texte = _sceller(doc, _restreint(tlp))
        self._exec(
            "INSERT INTO actions (id, alert_id, kind, status, proposed_at, enc, doc) "
            "VALUES (?,?,?,?,?,?,?)",
            (action_id, alert_id, kind, "proposed", time.time(), enc, texte))
        return action_id

    def _doc_action(self, row: sqlite3.Row) -> dict | None:
        doc = _ouvrir(row["enc"], row["doc"])
        if doc is None:
            return None
        doc.update(id=row["id"], alert_id=row["alert_id"], kind=row["kind"],
                   status=row["status"], proposed_at=row["proposed_at"],
                   decided_at=row["decided_at"], decided_by=row["decided_by"])
        return doc

    def get_action(self, action_id: str) -> dict | None:
        rows = self._all("SELECT * FROM actions WHERE id=?", (action_id,))
        return self._doc_action(rows[0]) if rows else None

    def list_actions(self, *, alert_id: str | None = None,
                     status: str | None = None) -> list[dict]:
        clauses, params = ["1=1"], []
        if alert_id:
            clauses.append("alert_id=?")
            params.append(alert_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        rows = self._all(
            f"SELECT * FROM actions WHERE {' AND '.join(clauses)} "
            f"ORDER BY proposed_at DESC", tuple(params))
        return [d for d in (self._doc_action(r) for r in rows) if d is not None]

    def decide_action(self, action_id: str, status: str, by: str,
                      result: dict | None = None) -> None:
        action = self.get_action(action_id)
        if action is None:
            raise KeyError(action_id)
        if result is not None:
            action["result"] = result
        enc, texte = _sceller(action, _restreint(action.get("tlp", "TLP:RED")))
        self._exec(
            "UPDATE actions SET status=?, decided_at=?, decided_by=?, enc=?, doc=? "
            "WHERE id=?", (status, time.time(), by, enc, texte, action_id))

    # -- FIM : empreinte de reference des fichiers ----------------------
    # Rien d'identifiant en clair : le chemin est scelle, le contenu n'est
    # represente que par un condensat a cle (jamais le SHA-256 nu, que l'on
    # retrouverait en le comparant a une liste d'empreintes connues).
    def fim_begin(self, root: str) -> tuple[bool, int]:
        """Ouvre un passage. -> (est_une_reference, numero_de_passage)."""
        rh = ioc_hash(root)
        with self._verrou:
            ligne = self._conn.execute(
                "SELECT baselined, generation FROM fim_roots WHERE root_hash=?",
                (rh,)).fetchone()
            gen = (ligne["generation"] if ligne else 0) + 1
            if ligne is None:
                self._conn.execute("INSERT INTO fim_roots (root_hash, baselined, "
                                   "generation) VALUES (?,0,?)", (rh, gen))
            else:
                self._conn.execute("UPDATE fim_roots SET generation=? "
                                   "WHERE root_hash=?", (gen, rh))
            self._conn.commit()
            return (not ligne or not ligne["baselined"]), gen

    def fim_mark_root(self, root: str) -> None:
        self._exec("UPDATE fim_roots SET baselined=1 WHERE root_hash=?",
                   (ioc_hash(root),))

    def fim_get(self, path: str) -> tuple[int, int, str] | None:
        rows = self._all("SELECT size, mtime_ns, content_tag FROM fim_files "
                         "WHERE path_hash=?", (ioc_hash(path),))
        return (rows[0][0], rows[0][1], rows[0][2]) if rows else None

    def fim_upsert_many(self, root: str, lignes: list[tuple], gen: int) -> None:
        """lignes : (chemin, taille, mtime_ns, condensat_de_contenu)."""
        rh = ioc_hash(root)
        enregistrements = []
        for chemin, taille, mtime_ns, tag in lignes:
            _, texte = _sceller({"path": chemin}, True)
            enregistrements.append((ioc_hash(chemin), rh, taille, mtime_ns, tag,
                                    gen, texte))
        with self._verrou:
            self._conn.executemany(
                "INSERT OR REPLACE INTO fim_files (path_hash, root_hash, size, "
                "mtime_ns, content_tag, seen_gen, doc) VALUES (?,?,?,?,?,?,?)",
                enregistrements)
            self._conn.commit()

    def fim_touch_many(self, chemins: list[str], gen: int) -> None:
        """Fichier inchange : on note seulement qu'il existe toujours."""
        with self._verrou:
            self._conn.executemany(
                "UPDATE fim_files SET seen_gen=? WHERE path_hash=?",
                [(gen, ioc_hash(c)) for c in chemins])
            self._conn.commit()

    def fim_vanished(self, root: str, gen: int) -> list[str]:
        """Chemins de la racine non revus au passage `gen` : supprimes."""
        rows = self._all("SELECT doc FROM fim_files WHERE root_hash=? AND seen_gen<?",
                         (ioc_hash(root), gen))
        chemins = []
        for (texte,) in rows:
            doc = _ouvrir(1, texte)
            if doc:
                chemins.append(doc["path"])
        return chemins

    def fim_forget(self, chemins: list[str]) -> None:
        with self._verrou:
            self._conn.executemany("DELETE FROM fim_files WHERE path_hash=?",
                                   [(ioc_hash(c),) for c in chemins])
            self._conn.commit()

    def fim_count(self, root: str | None = None) -> int:
        if root is None:
            return self._all("SELECT COUNT(*) FROM fim_files")[0][0]
        return self._all("SELECT COUNT(*) FROM fim_files WHERE root_hash=?",
                         (ioc_hash(root),))[0][0]

    # -- audit : qui a fait quoi ---------------------------------------
    def audit(self, actor: str, action: str, target: str, detail: str = "") -> None:
        """Aucune valeur d'indicateur ici : des identifiants seulement."""
        self._exec("INSERT INTO audit (at, actor, action, target, detail) "
                   "VALUES (?,?,?,?,?)",
                   (time.time(), actor, action, target, detail[:300]))

    def audit_tail(self, n: int = 50) -> list[dict]:
        return [dict(r) for r in self._all(
            "SELECT at, actor, action, target, detail FROM audit "
            "ORDER BY id DESC LIMIT ?", (int(n),))]

    # -- entretien -----------------------------------------------------
    def purge(self, days: int | None = None) -> int:
        """Retention — meme duree que le cache. Les alertes OUVERTES restent."""
        limite = time.time() - (days or config.CACHE_RETENTION_DAYS) * 86400
        marques = ",".join("?" * len(STATUTS_OUVERTS))
        with self._verrou:
            anciennes = [r[0] for r in self._conn.execute(
                f"SELECT id FROM alerts WHERE received_at<? "
                f"AND status NOT IN ({marques})", (limite, *STATUTS_OUVERTS))]
            for lot in range(0, len(anciennes), 500):
                morceau = anciennes[lot:lot + 500]
                q = ",".join("?" * len(morceau))
                self._conn.execute(f"DELETE FROM alert_iocs WHERE alert_id IN ({q})", morceau)
                self._conn.execute(f"DELETE FROM actions WHERE alert_id IN ({q})", morceau)
                self._conn.execute(f"DELETE FROM alerts WHERE id IN ({q})", morceau)
            # La memoire d'un indicateur survit aux alertes quand un analyste
            # s'est prononce (verdict ou liste) : c'est de la connaissance.
            n = self._conn.execute(
                "DELETE FROM iocs WHERE last_seen<? AND verdict='' AND listing=''",
                (limite,)).rowcount
            self._conn.execute("DELETE FROM audit WHERE at<?", (limite,))
            self._conn.commit()
        return len(anciennes) + n


# ---------------------------------------------------------------------
_instances: dict[str, Store] = {}
_verrou_global = threading.Lock()


def get_store() -> Store:
    """Une instance par chemin : un test qui change SOC_DB_PATH obtient sa
    propre base sans toucher a celle de l'analyste."""
    chemin = str(settings.db_path())
    with _verrou_global:
        if chemin not in _instances:
            _instances[chemin] = Store(Path(chemin))
        return _instances[chemin]
