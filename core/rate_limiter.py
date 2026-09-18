"""Gestion des quotas par source.

Deux contraintes distinctes sont traitees ici :

  * le DEBIT — VirusTotal n'accepte que 4 requetes par minute, et les
    regles de scraping imposent 2 a 3 secondes entre deux requetes sur un
    meme domaine (regle n.3), sans parallelisme sur ce domaine (regle n.4) ;
  * le VOLUME — 500 requetes VirusTotal par jour, 1000 pour AbuseIPDB.

Les compteurs journaliers sont persistes : redemarrer le serveur ne doit
pas remettre un quota a zero, sous peine de depassement silencieux.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import config

_STATE_PATH = config.CACHE_DIR / "quota_state.json"


class QuotaExceeded(RuntimeError):
    """Le quota journalier de la source est epuise."""


@dataclass
class _SourceState:
    """Etat de debit d'une seule source."""
    limit: config.RateLimit
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    last_call: float = 0.0
    minute_window: deque[float] = field(default_factory=deque)
    day_count: int = 0
    day: str = field(default_factory=lambda: date.today().isoformat())

    def _roll_day(self) -> None:
        today = date.today().isoformat()
        if self.day != today:
            self.day = today
            self.day_count = 0


class RateLimiter:
    """Ordonnanceur de requetes, une file par source.

    Le verrou par source garantit la regle n.4 : jamais deux requetes
    simultanees vers le meme domaine scrape.
    """

    def __init__(self) -> None:
        self._states: dict[str, _SourceState] = {}
        self._load()

    # -- etat persistant ----------------------------------------------
    def _load(self) -> None:
        if not _STATE_PATH.exists():
            return
        try:
            raw = json.loads(_STATE_PATH.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return
        today = date.today().isoformat()
        for name, entry in raw.get("sources", {}).items():
            if entry.get("day") != today:
                continue
            state = self._state(name)
            state.day = entry["day"]
            state.day_count = int(entry.get("count", 0))

    def _save(self) -> None:
        payload = {
            "sources": {
                name: {"day": st.day, "count": st.day_count}
                for name, st in self._states.items()
                if st.day_count
            }
        }
        try:
            _STATE_PATH.write_text(
                json.dumps(payload, indent=2), encoding="utf-8"
            )
        except OSError:
            pass  # la persistance du quota ne doit jamais casser une analyse

    def _state(self, source: str) -> _SourceState:
        if source not in self._states:
            limit = config.RATE_LIMITS.get(source, config.DEFAULT_RATE_LIMIT)
            self._states[source] = _SourceState(limit=limit)
        return self._states[source]

    # -- interrogation ------------------------------------------------
    def remaining_today(self, source: str) -> int | None:
        """Requetes encore disponibles aujourd'hui, None si illimite."""
        state = self._state(source)
        state._roll_day()
        if state.limit.per_day is None:
            return None
        return max(0, state.limit.per_day - state.day_count)

    def has_quota(self, source: str) -> bool:
        remaining = self.remaining_today(source)
        return remaining is None or remaining > 0

    def estimated_wait(self, source: str) -> float:
        """Attente approximative avant la prochaine requete, en secondes."""
        state = self._state(source)
        now = time.monotonic()
        wait = max(0.0, state.limit.min_interval_s - (now - state.last_call))
        if state.limit.per_minute:
            window = [t for t in state.minute_window if now - t < 60.0]
            if len(window) >= state.limit.per_minute:
                wait = max(wait, 60.0 - (now - window[0]))
        return wait

    # -- acquisition --------------------------------------------------
    async def acquire(self, source: str, *, max_wait: float | None = None) -> None:
        """Attend le creneau autorise pour interroger `source`.

        Leve QuotaExceeded si le quota journalier est epuise, ou si
        l'attente necessaire depasse `max_wait`.
        """
        state = self._state(source)
        async with state.lock:
            state._roll_day()

            if state.limit.per_day is not None and state.day_count >= state.limit.per_day:
                raise QuotaExceeded(
                    f"Quota journalier epuise pour {source} "
                    f"({state.limit.per_day} requetes). Reprise demain."
                )

            now = time.monotonic()

            # Fenetre glissante d'une minute
            if state.limit.per_minute:
                while state.minute_window and now - state.minute_window[0] >= 60.0:
                    state.minute_window.popleft()
                if len(state.minute_window) >= state.limit.per_minute:
                    wait = 60.0 - (now - state.minute_window[0])
                    if max_wait is not None and wait > max_wait:
                        raise QuotaExceeded(
                            f"Debit sature pour {source} : {wait:.1f} s d'attente "
                            f"necessaires, budget {max_wait:.1f} s."
                        )
                    await asyncio.sleep(max(0.0, wait))
                    now = time.monotonic()
                    while state.minute_window and now - state.minute_window[0] >= 60.0:
                        state.minute_window.popleft()

            # Intervalle minimal entre deux requetes
            gap = state.limit.min_interval_s - (now - state.last_call)
            if gap > 0:
                if max_wait is not None and gap > max_wait:
                    raise QuotaExceeded(
                        f"Intervalle minimal non tenable pour {source} : "
                        f"{gap:.1f} s requises, budget {max_wait:.1f} s."
                    )
                await asyncio.sleep(gap)

            state.last_call = time.monotonic()
            state.minute_window.append(state.last_call)
            state.day_count += 1
            self._save()

    def snapshot(self) -> dict[str, dict]:
        """Etat des quotas, pour diagnostic et pour le rapport."""
        out: dict[str, dict] = {}
        for name, st in self._states.items():
            st._roll_day()
            out[name] = {
                "used_today": st.day_count,
                "daily_limit": st.limit.per_day,
                "remaining": self.remaining_today(name),
                "per_minute": st.limit.per_minute,
                "min_interval_s": st.limit.min_interval_s,
            }
        return out


# Instance partagee par tout le processus : les quotas sont globaux.
limiter = RateLimiter()
