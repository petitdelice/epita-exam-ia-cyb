"""Outils de l'environnement de modération Twotch.tv.

Deux familles d'outils, séparées volontairement :

* LECTURE (exposés au LLM) : search_history, search_ban, get_platform_rules, get_channel_rules,
  plus search_other_channels (contexte inter-chaînes) utilisé par le nœud de collecte.
* ACTION (jamais exposés au LLM) : delete_message, warn_user, timeout_user, ban_user.
  Ils ne sont appelés que par le nœud d'exécution déterministe du graphe, qui vérifie la cible.

Les fichiers fournis dans datas/ ne sont jamais modifiés : les actions sont enregistrées dans
un journal en mémoire (ACTION_LOG), qui simule l'API de modération.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from langchain_core.tools import tool

ROOT = Path(__file__).resolve().parent.parent   # racine du projet (moderation/ en est un sous-dossier)
DATA_DIR = ROOT / "datas"

RULES: dict = json.loads((DATA_DIR / "rules.json").read_text(encoding="utf-8"))
HISTORY: list[dict] = json.loads((DATA_DIR / "sanctions_history.json").read_text(encoding="utf-8"))

CHANNELS = [k for k in RULES if k != "platform"]

# Journal des actions exécutées (simulation de l'API de modération)
ACTION_LOG: list[dict] = []


def _sorted(entries: list[dict]) -> list[dict]:
    return sorted(entries, key=lambda e: e["timestamp"])


# ---------------------------------------------------------------------------
# Fonctions pures (utilisées par le pipeline et par les outils LangChain)
# ---------------------------------------------------------------------------

def history_of(user: str, channel: str, before: str | None = None) -> list[dict]:
    """Sanctions de `user` sur `channel`, chronologiques, antérieures à `before` si fourni."""
    out = [e for e in HISTORY if e["user"] == user and e["channel"] == channel]
    if before:
        out = [e for e in out if e["timestamp"] < before]
    return _sorted(out)


def other_channels_history(user: str, channel: str, before: str | None = None) -> list[dict]:
    out = [e for e in HISTORY if e["user"] == user and e["channel"] != channel]
    if before:
        out = [e for e in out if e["timestamp"] < before]
    return _sorted(out)


def banned_channels(user: str) -> list[str]:
    return sorted({e["channel"] for e in HISTORY if e["user"] == user and e["sanction"] == "ban"})


def platform_rules() -> list[dict]:
    return RULES["platform"]


def channel_rules(channel: str) -> dict:
    if channel not in RULES or channel == "platform":
        raise ValueError(f"chaîne inconnue : {channel!r}")
    return RULES[channel]


def known_user(user: str) -> bool:
    return any(e["user"] == user for e in HISTORY)


# ---------------------------------------------------------------------------
# Outils de LECTURE (exposés au LLM)
# ---------------------------------------------------------------------------

@tool
def search_history(user: str, channel: str) -> str:
    """Historique des sanctions (warning, timeout, ban) d'un utilisateur sur UNE chaîne."""
    return json.dumps(history_of(user, channel), ensure_ascii=False)


@tool
def search_ban(user: str) -> str:
    """Liste des chaînes sur lesquelles l'utilisateur a été banni."""
    return json.dumps(banned_channels(user), ensure_ascii=False)


@tool
def get_platform_rules() -> str:
    """Règles générales de la plateforme Twotch.tv."""
    return json.dumps(platform_rules(), ensure_ascii=False)


@tool
def get_channel_rules(channel: str) -> str:
    """Règles spécifiques d'une chaîne (channel_1 ... channel_5)."""
    try:
        return json.dumps(channel_rules(channel), ensure_ascii=False)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})


READ_TOOLS = [search_history, search_ban, get_platform_rules, get_channel_rules]


# ---------------------------------------------------------------------------
# Outils d'ACTION (réservés au nœud d'exécution, JAMAIS liés au LLM)
# ---------------------------------------------------------------------------

def _record(action: str, **kw) -> dict:
    entry = {"action": action, "at": datetime.now().isoformat(timespec="seconds"), **kw}
    ACTION_LOG.append(entry)
    return entry


def delete_message(message_id: str, channel: str) -> dict:
    return _record("delete_message", message_id=message_id, channel=channel)


def warn_user(user: str, channel: str, reason: str) -> dict:
    return _record("warn_user", user=user, channel=channel, reason=reason)


def timeout_user(user: str, channel: str, duration_s: int, reason: str) -> dict:
    return _record("timeout_user", user=user, channel=channel, duration_s=duration_s, reason=reason)


def ban_user(user: str, channel: str, reason: str) -> dict:
    return _record("ban_user", user=user, channel=channel, reason=reason)


ACTION_TOOLS = {
    "delete_message": delete_message,
    "warn_user": warn_user,
    "timeout_user": timeout_user,
    "ban_user": ban_user,
}
