"""Cache SQLite chiffre au repos — REQ-S-07, niveau 0 d'interrogation.

Le fichier threat_cache.db contient l'historique complet des
investigations. C'est un actif sensible en soi : il revele quels
indicateurs ont ete recherches et a quelles dates, donc quels incidents
l'organisation a traites. Un attaquant qui l'obtient apprend ce que la
defense a vu — et, par deduction, ce qu'elle n'a pas vu.

Le chiffrement est applicatif (Fernet / AES-128-CBC + HMAC via la
bibliotheque cryptography) plutot que SQLCipher, qui n'est pas
installable par pip sans compilation. La cle vit dans le trousseau du
systeme d'exploitation via keyring : DPAPI sous Windows, Keychain sous
macOS, Secret Service sous Linux. Elle n'est jamais ecrite sur disque en
clair ni versionnee.

Deux bases distinctes sont tenues : les IOC classifies AMBER et RED sont
stockes a part, dans une base non exportable (REQ-S-03).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

import config
from config import IOCType

log = logging.getLogger("threat_intel.cache")

_KEYRING_SERVICE = "mcp-threat-intel"
_KEYRING_USER = "cache-encryption-key"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cache_entries (
    key          TEXT PRIMARY KEY,
    ioc_hash     TEXT,               -- SHA-256 de l'IOC, jamais sa valeur
    ioc_type     TEXT NOT NULL,
    source       TEXT NOT NULL,
    payload      BLOB NOT NULL,      -- chiffre
    created_at   REAL NOT NULL,
    expires_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_expires  ON cache_entries(expires_at);
CREATE INDEX IF NOT EXISTS idx_source   ON cache_entries(source);
-- idx_ioc_hash est cree par _init_schema, apres la migration de colonne.

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         REAL NOT NULL,
    ioc_hash   TEXT NOT NULL,        -- SHA-256 de l'IOC, jamais sa valeur
    ioc_type   TEXT NOT NULL,
    source     TEXT NOT NULL,
    tlp        TEXT NOT NULL,
    outcome    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
"""


def _load_or_create_key() -> bytes:
    """Recupere la cle de chiffrement, ou en cree une au premier lancement.

    Ordre de resolution :
      1. variable d'environnement CACHE_ENCRYPTION_KEY (migration, CI) ;
      2. trousseau du systeme ;
      3. generation d'une cle neuve, rangee dans le trousseau.

    Si le trousseau est indisponible (machine sans service de secrets), on
    bascule sur un fichier a permissions restreintes, en journalisant
    clairement la degradation : mieux vaut un chiffrement imparfait et
    signale qu'un stockage en clair silencieux.
    """
    env_key = os.getenv("CACHE_ENCRYPTION_KEY")
    if env_key:
        return env_key.encode()

    try:
        import keyring
        stored = keyring.get_password(_KEYRING_SERVICE, _KEYRING_USER)
        if stored:
            return stored.encode()
        key = Fernet.generate_key()
        keyring.set_password(_KEYRING_SERVICE, _KEYRING_USER, key.decode())
        log.info("Cle de chiffrement du cache generee et rangee dans le trousseau.")
        return key
    except Exception as exc:  # keyring absent ou sans backend utilisable
        log.warning(
            "Trousseau systeme indisponible (%s) — repli sur un fichier local "
            "a permissions restreintes.", type(exc).__name__,
        )

    fallback = config.CACHE_DIR / ".cache_key"
    if fallback.exists():
        return fallback.read_bytes().strip()
    key = Fernet.generate_key()
    fallback.write_bytes(key)
    try:
        os.chmod(fallback, 0o600)
    except OSError:
        pass
    return key


_fernet_partage: Fernet | None = None


def get_fernet() -> Fernet:
    """Chiffreur partage, construit sur la MEME cle que le cache.

    Le journal des analyses s'en sert pour ne jamais ecrire en clair un
    indicateur classifie TLP:AMBER ou TLP:RED : une seule cle a proteger,
    une seule a perdre.
    """
    global _fernet_partage
    if _fernet_partage is None:
        _fernet_partage = Fernet(_load_or_create_key())
    return _fernet_partage


def derived_key(contexte: str) -> bytes:
    """Cle d'identification derivee de la cle de chiffrement, par contexte.

    Sert aux condensats d'indicateurs hors du cache (base du SOC) : meme
    garantie que pour le cache, un condensat n'est calculable que par qui
    possede la cle. Un contexte distinct par usage evite qu'un condensat de
    l'un soit rejouable dans l'autre.
    """
    return hashlib.sha256(
        f"threat-intel/{contexte}|".encode("utf-8") + _load_or_create_key()
    ).digest()


class ThreatCache:
    """Cache chiffre, a duree de vie differenciee par type d'IOC."""

    def __init__(self, path: Path | None = None, *, restricted: bool = False) -> None:
        self.path = path or (
            config.CACHE_DIR / ("threat_cache_restricted.db" if restricted
                                else "threat_cache.db")
        )
        self.restricted = restricted
        cle = _load_or_create_key()
        self._fernet = Fernet(cle)
        # Cle d'identification des entrees, DERIVEE de la cle de chiffrement
        # par un contexte distinct : les condensats d'indicateurs ne sont
        # donc calculables que par qui possede la cle. Un SHA-256 nu d'une
        # adresse IPv4 se retrouve par force brute en quelques secondes
        # (2^32 candidats) : la base, meme chiffree, aurait revele quelles
        # adresses ont ete investiguees. Un HMAC ne le permet pas.
        self._cle_id = hashlib.sha256(b"threat-intel/ioc-id/v1|" + cle).digest()
        self._local = threading.local()
        self._init_schema()

    # -- connexion ----------------------------------------------------
    @property
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.path), timeout=10.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return conn

    def _init_schema(self) -> None:
        self._conn.executescript(_SCHEMA)
        # Migration des bases creees avant l'ajout de ioc_hash. Les
        # anciennes entrees restent utilisables en lecture ; elles ne
        # portent simplement pas de condensat, puisque la valeur de
        # l'IOC n'a jamais ete conservee et ne peut pas etre retrouvee.
        # Elles expirent d'elles-memes.
        # La migration demande un verrou exclusif. Si un autre processus
        # tient la base au meme instant, on ne fait pas echouer
        # l'ouverture du cache : seule invalidate() « toutes sources »
        # resterait partielle, et la migration reussira a la prochaine
        # ouverture.
        try:
            colonnes = {r[1] for r in
                        self._conn.execute("PRAGMA table_info(cache_entries)")}
            if "ioc_hash" not in colonnes:
                self._conn.execute(
                    "ALTER TABLE cache_entries ADD COLUMN ioc_hash TEXT")
                log.info("Cache migre : colonne ioc_hash ajoutee.")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ioc_hash "
                "ON cache_entries(ioc_hash)")
        except sqlite3.OperationalError as exc:
            log.warning("Migration du cache reportee : %s", exc)
        self._conn.commit()

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # -- chiffrement --------------------------------------------------
    def _encrypt(self, obj: Any) -> bytes:
        return self._fernet.encrypt(
            json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        )

    def _decrypt(self, blob: bytes) -> Any | None:
        try:
            return json.loads(self._fernet.decrypt(blob).decode("utf-8"))
        except (InvalidToken, json.JSONDecodeError, UnicodeDecodeError):
            # Cle changee ou entree corrompue : on ignore, on ne casse pas.
            return None

    def _key(self, ioc_value: str, source: str, level: str | None = None) -> str:
        """Condensat identifiant une entree de cache.

        Le NIVEAU fait partie de l'identite. Deux connecteurs peuvent
        porter le meme nom a des niveaux differents — malwarebazaar et
        urlhaus existent en feed local ET en interface programmable. Sans
        le niveau, ils partageaient la meme entree : le second appele
        recevait le verdict du premier, avec sa preuve, tout en pesant une
        seconde fois dans le score. Le moteur croyait a la convergence de
        deux sources la ou il n'y avait qu'une observation.

        Sans niveau, l'ancienne forme est conservee : les appels directs
        (tests, invalidation manuelle) gardent leur comportement.
        """
        identite = f"{source}@{level}" if level else source
        raw = f"{identite}|{ioc_value.lower()}".encode("utf-8")
        return hmac.new(self._cle_id, raw, hashlib.sha256).hexdigest()

    def _ioc_hash(self, ioc_value: str) -> str:
        """Condensat de l'indicateur seul, toutes sources confondues.

        Permet de retrouver toutes les entrees d'un meme IOC sans jamais
        ecrire sa valeur en clair sur le disque.
        """
        return hmac.new(self._cle_id, ioc_value.lower().encode("utf-8"),
                        hashlib.sha256).hexdigest()

    # -- lecture / ecriture -------------------------------------------
    def get(self, ioc_value: str, source: str, *, allow_stale: bool = False,
            level: str | None = None) -> tuple[Any, float] | None:
        """Retourne (charge, age_en_secondes) ou None.

        `allow_stale` sert au mode degrade : hors ligne, une entree
        perimee reste preferable a l'absence de donnee, pourvu que son age
        soit affiche a l'utilisateur.
        """
        row = self._conn.execute(
            "SELECT payload, created_at, expires_at FROM cache_entries WHERE key = ?",
            (self._key(ioc_value, source, level),),
        ).fetchone()
        if row is None:
            return None

        now = time.time()
        if row["expires_at"] < now and not allow_stale:
            return None

        payload = self._decrypt(row["payload"])
        if payload is None:
            return None
        return payload, now - row["created_at"]

    def set(self, ioc_value: str, source: str, payload: Any,
            *, ioc_type: IOCType | str = IOCType.UNKNOWN,
            ttl: int | None = None, level: str | None = None) -> None:
        """Ecrit une entree chiffree, avec le TTL du type d'IOC."""
        t = ioc_type.value if isinstance(ioc_type, IOCType) else str(ioc_type)
        if ttl is None:
            key_type = ioc_type if isinstance(ioc_type, IOCType) else IOCType.UNKNOWN
            ttl = config.CACHE_TTL_SECONDS.get(key_type, config.DEFAULT_CACHE_TTL)

        now = time.time()
        self._conn.execute(
            "INSERT OR REPLACE INTO cache_entries "
            "(key, ioc_hash, ioc_type, source, payload, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self._key(ioc_value, source, level), self._ioc_hash(ioc_value), t, source,
             self._encrypt(payload), now, now + ttl),
        )
        self._conn.commit()

    def invalidate(self, ioc_value: str, source: str | None = None) -> int:
        """Supprime les entrees d'un indicateur. Retourne le nombre efface.

        Sans `source`, toutes les sources sont concernees : c'est le cas
        utile quand une correction de code rend les reponses memorisees
        obsoletes.
        """
        if source:
            # Suppression par indicateur ET source, non par clef : depuis
            # que la clef porte le niveau, une meme source peut avoir
            # plusieurs entrees. Purger « malwarebazaar » doit les purger
            # toutes, feed local comme interface programmable.
            cur = self._conn.execute(
                "DELETE FROM cache_entries WHERE ioc_hash = ? AND source = ?",
                (self._ioc_hash(ioc_value), source))
        else:
            cur = self._conn.execute(
                "DELETE FROM cache_entries WHERE ioc_hash = ?",
                (self._ioc_hash(ioc_value),))
        self._conn.commit()
        return cur.rowcount

    # -- journal d'audit ----------------------------------------------
    def log_query(self, ioc_value: str, ioc_type: IOCType | str,
                  source: str, tlp: str, outcome: str) -> None:
        """Trace une requete sortante (REQ-NF-04).

        L'IOC est enregistre sous forme d'empreinte, jamais en clair : le
        journal ne doit pas devenir une seconde fuite.
        """
        t = ioc_type.value if isinstance(ioc_type, IOCType) else str(ioc_type)
        self._conn.execute(
            "INSERT INTO audit_log (at, ioc_hash, ioc_type, source, tlp, outcome) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (time.time(), self._ioc_hash(ioc_value),
             t, source, tlp, outcome),
        )
        self._conn.commit()

    # -- entretien ----------------------------------------------------
    def purge_expired(self) -> int:
        cur = self._conn.execute(
            "DELETE FROM cache_entries WHERE expires_at < ?", (time.time(),))
        self._conn.commit()
        return cur.rowcount

    def purge_retention(self, days: int | None = None) -> int:
        """Purge de retention — REQ-S-07, 90 jours par defaut."""
        limit = time.time() - (days or config.CACHE_RETENTION_DAYS) * 86400
        n = self._conn.execute(
            "DELETE FROM cache_entries WHERE created_at < ?", (limit,)).rowcount
        n += self._conn.execute(
            "DELETE FROM audit_log WHERE at < ?", (limit,)).rowcount
        self._conn.commit()
        if n:
            log.info("Purge de retention : %d entrees supprimees.", n)
        return n

    def stats(self) -> dict:
        row = self._conn.execute(
            "SELECT COUNT(*) AS total, "
            "       SUM(CASE WHEN expires_at >= ? THEN 1 ELSE 0 END) AS fresh "
            "FROM cache_entries", (time.time(),)).fetchone()
        audit = self._conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()
        return {
            "path": str(self.path),
            "encrypted_at_rest": True,
            "restricted_store": self.restricted,
            "entries_total": row["total"] or 0,
            "entries_fresh": row["fresh"] or 0,
            "audit_entries": audit["n"] or 0,
            "retention_days": config.CACHE_RETENTION_DAYS,
        }

    def purge_all(self) -> None:
        """Effacement complet — a executer en fin de projet."""
        self._conn.executescript(
            "DELETE FROM cache_entries; DELETE FROM audit_log; VACUUM;")
        self._conn.commit()


_default: ThreatCache | None = None
_restricted: ThreatCache | None = None


def get_cache(*, restricted: bool = False) -> ThreatCache:
    """Cache partage. Les IOC AMBER et RED vont dans une base separee."""
    global _default, _restricted
    if restricted:
        if _restricted is None:
            _restricted = ThreatCache(restricted=True)
        return _restricted
    if _default is None:
        _default = ThreatCache()
    return _default
