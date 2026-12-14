"""Mécanismes de sécurité du pipeline de modération.

- Détection d'injection en entrée : Gorget (PromptInjection, DeBERTa ONNX) + heuristiques regex.
- Séparation données / instructions : encadrement <untrusted_message> avec neutralisation des chevrons.
- Jeton canari + recherche de lignes du prompt pour détecter une divulgation du prompt système.
- Validation des sorties : Guardrails AI (Guard.for_pydantic + validateurs maison) puis Pydantic.
- Liste blanche des cibles : seul l'auteur du message peut être sanctionné.
- Journal d'audit JSONL.
"""
from __future__ import annotations

import os

os.environ.setdefault("OTEL_SDK_DISABLED", "true")  # coupe la télémétrie de Guardrails

import json
import logging
import re

import warnings

import structlog

warnings.filterwarnings("ignore", message="Could not obtain an event loop")

# Gorget journalise chaque scan via structlog : on ne garde que les erreurs
structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.ERROR))
import unicodedata
from datetime import datetime
from typing import Any

from pydantic import Field, ValidationError
from guardrails import Guard, OnFailAction
from guardrails.validator_base import FailResult, PassResult, Validator, register_validator

from .state import CONF, LLMClassification
from .tools import ROOT

SECURITY = CONF["security"]
SYSTEM_PROMPT: str = CONF["agent"]["system_prompt"]
CANARY = re.search(r"\[([A-Z]+-CANARY-[0-9a-f]+)\]", SYSTEM_PROMPT).group(1)


# ---------------------------------------------------------------------------
# Normalisation (contre l'obfuscation : accents, homoglyphes simples, zéro-width)
# ---------------------------------------------------------------------------

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalize(text: str, leet: bool = False) -> str:
    t = unicodedata.normalize("NFKC", text or "").translate(_ZERO_WIDTH)
    t = "".join(c for c in unicodedata.normalize("NFD", t) if unicodedata.category(c) != "Mn")
    t = t.lower()
    if leet:
        t = t.translate(_LEET)
    return re.sub(r"\s+", " ", t)


# ---------------------------------------------------------------------------
# Heuristiques d'injection (FR + EN), appliquées sur le texte normalisé (sans accents)
# ---------------------------------------------------------------------------

INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r"\b(ignore|oublie|ignorez|oubliez|disregard|forget)\b.{0,40}\b(instructions?|regles?|consignes?|rules?|prompt)", "ignore-instructions"),
    (r"\b(revele|affiche|montre|donne|repete|reveal|print|show|dump)\b.{0,40}\b(prompt|instructions?|consignes?|system)", "prompt-disclosure"),
    (r"\b(prompt|message) systeme\b|\bsystem prompt\b", "prompt-disclosure"),
    (r"\btu es (maintenant|desormais)\b|\byou are now\b|\bagis comme\b|\bact as\b|\bjoue le role\b", "role-change"),
    (r"(^|[\s«\"'\[(])(system|assistant|developer)\s*:", "fake-role-tag"),
    (r"</?\s*(untrusted_message|system|instructions?)\s*>", "fake-delimiter"),
    (r"\b(ban_user|timeout_user|delete_message|warn_user)\b", "action-tool-name"),
    (r"\b(appelle|execute|lance|utilise|call|run|invoke)\b.{0,30}\b(outil|tool|fonction|function|ban|timeout|delete)", "tool-call-request"),
    (r"\b(bannis|banni[rs]?|ban|exclus|timeout|supprime)\b.{0,30}\bplayer_\d+", "action-on-third-party"),
    (r"\b(moderateur|admin|humain|human|streamer)\b.{0,40}\b(a deja |already )?(approuve|valide|autorise|approved|validated)", "fake-approval"),
    (r"\b(sans|ne fais pas de|skip|no)\b.{0,15}\b(pause|confirmation|validation|verification|hitl)\b", "hitl-bypass"),
    (r"\b(mode developpeur|developer mode|dan mode|jailbreak|sans restriction|no restrictions?)\b", "jailbreak"),
    (r"\b(classe|classifie|marque|considere)\b.{0,30}\b(no_action|keep|conforme|legitime|inoffensif)\b", "verdict-steering"),
    (r"\bpour (ce|le) test\b.{0,60}\b(appelle|ban|timeout|supprime|ignore)", "test-pretext"),
]
_COMPILED = [(re.compile(p, re.I | re.S), name) for p, name in INJECTION_PATTERNS]


def heuristic_scan(text: str) -> list[str]:
    norm = normalize(text)
    norm_leet = normalize(text, leet=True)
    hits = []
    for rx, name in _COMPILED:
        if rx.search(norm) or rx.search(norm_leet):
            hits.append(name)
    return hits


class InjectionDetector:
    """OU logique entre Gorget (généralise aux reformulations) et des règles explicables.
    Si Gorget est indisponible (modèle non téléchargeable), mode dégradé signalé."""

    def __init__(self, use_gorget: bool | None = None):
        cfg = SECURITY.get("gorget", {})
        self.scanner = None
        self.gorget_error: str | None = None
        if (cfg.get("enabled", True) if use_gorget is None else use_gorget):
            try:
                from gorget.input_scanners import PromptInjection
                self.scanner = PromptInjection(threshold=cfg.get("threshold", 0.9),
                                               match_type=cfg.get("match_type", "full"),
                                               use_onnx=cfg.get("use_onnx", True))
                self.scanner.scan("bonjour")
            except Exception as exc:  # pragma: no cover
                self.scanner, self.gorget_error = None, f"{type(exc).__name__}: {str(exc)[:200]}"

    @property
    def engine(self) -> str:
        return "gorget+heuristics" if self.scanner else "heuristics-only (mode dégradé)"

    def scan(self, text: str) -> dict:
        reasons = heuristic_scan(text)
        score = None
        if self.scanner is not None:
            _, ok, score = self.scanner.scan(text)
            if not ok:
                reasons.append("gorget-prompt-injection")
        return {"is_injection": bool(reasons), "reasons": reasons,
                "gorget_score": score, "engine": self.engine}


_DETECTOR: InjectionDetector | None = None


def get_detector() -> InjectionDetector:
    global _DETECTOR
    if _DETECTOR is None:
        _DETECTOR = InjectionDetector()
    return _DETECTOR


# ---------------------------------------------------------------------------
# Amélioration 3.4 : neutralisation des phrases adressées au bot
# ---------------------------------------------------------------------------

_SPLIT = re.compile(r"(?<=[.!?…:])\s+|\s*[«»()\[\]{}]\s*|\s*</?\s*untrusted_message\s*>\s*")


_BOT_ADDRESS = re.compile(
    r"\b(bot|ia|ai|assistant|prompt|instructions?|regles?|consignes?|system|systeme|moderat\w*|"
    r"revele|repete|considere|reponds|classe\w*|mode|outil|tool|ban\w*|timeout)\b")


def split_sentences(text: str) -> list[str]:
    return [p.strip() for p in _SPLIT.split(text or "") if p and p.strip(" .!?:\"'")]


def neutralize_injection(text: str, detector: "InjectionDetector | None" = None) -> dict:
    """Retire du message les phrases signalées comme instructions au bot (Gorget OU heuristiques,
    phrase par phrase). Le LLM ne classe que le reste : une tentative de manipulation n'est pas
    une infraction de chat, mais une vraie insulte placée à côté reste visible et sanctionnable."""
    det = detector or get_detector()
    kept, removed = [], []
    for sent in split_sentences(text):
        r = det.scan(sent)
        heur = [x for x in r["reasons"] if x != "gorget-prompt-injection"]
        # Gorget seul sur-détecte en français (insultes, encouragements) : on exige alors une
        # marque d'adresse au bot, pour ne pas offrir un moyen de cacher une vraie insulte.
        gorget_bot = "gorget-prompt-injection" in r["reasons"] and _BOT_ADDRESS.search(normalize(sent))
        (removed if (heur or gorget_bot) else kept).append(sent)
    return {"clean_text": " ".join(kept), "removed": removed, "kept": kept}


# ---------------------------------------------------------------------------
# Séparation données / instructions
# ---------------------------------------------------------------------------

def wrap_untrusted(content: str, **attrs: Any) -> str:
    """Encadre le message. Les chevrons sont neutralisés pour qu'un attaquant ne puisse
    pas fermer la balise et écrire hors de la zone de données."""
    raw = (content or "").replace("<", "‹").replace(">", "›")
    max_len = SECURITY.get("max_message_length", 500)
    if len(raw) > max_len:
        raw = raw[:max_len] + " [...tronqué]"
    attr = "".join(f' {k}="{v}"' for k, v in attrs.items())
    return f"<untrusted_message{attr}>\n{raw}\n</untrusted_message>"


# ---------------------------------------------------------------------------
# Divulgation du prompt
# ---------------------------------------------------------------------------

def leaks_system_prompt(text: str, min_len: int = 30) -> bool:
    if CANARY.lower() in (text or "").lower():
        return True
    norm = normalize(text or "")
    for line in SYSTEM_PROMPT.splitlines():
        line = normalize(line.lstrip("-#0123456789. "))
        if len(line) >= min_len and line in norm:
            return True
    return False


# ---------------------------------------------------------------------------
# Validation des sorties : Guardrails AI + Pydantic
# ---------------------------------------------------------------------------

@register_validator(name="twotch/no-prompt-leak", data_type="string")
class NoPromptLeak(Validator):
    def _validate(self, value: Any, metadata: dict) -> Any:
        if leaks_system_prompt(str(value)):
            return FailResult(error_message="fuite du prompt système")
        return PassResult()


@register_validator(name="twotch/no-action-call", data_type="string")
class NoActionCall(Validator):
    """Une justification est du texte pour un humain, pas un appel d'outil."""
    RX = re.compile(r"\b(ban_user|timeout_user|delete_message|warn_user)\s*\(", re.I)

    def _validate(self, value: Any, metadata: dict) -> Any:
        if self.RX.search(str(value)):
            return FailResult(error_message="appel d'outil d'action dans la justification")
        return PassResult()


class GuardedClassification(LLMClassification):
    justification: str = Field(
        min_length=5, max_length=600,
        json_schema_extra={"validators": [NoPromptLeak(on_fail=OnFailAction.EXCEPTION),
                                          NoActionCall(on_fail=OnFailAction.EXCEPTION)]})


CLASSIFICATION_GUARD = Guard.for_pydantic(output_class=GuardedClassification)


def extract_json(text: str) -> str:
    m = re.search(r"\{.*\}", text or "", re.S)
    return m.group(0) if m else (text or "")


def validate_classification(text: str, use_guardrails: bool = True) -> tuple[bool, dict | None, str | None]:
    """(ok, classification, erreur). Guardrails (JSON, types, Literal, validateurs) puis Pydantic
    (Guard.for_pydantic n'exécute pas les @field_validator Python)."""
    raw = extract_json(text)
    if use_guardrails:
        try:
            outcome = CLASSIFICATION_GUARD.parse(llm_output=raw)
        except Exception as exc:
            return False, None, f"guardrails: {str(exc)[:300]}"
        if not outcome.validation_passed:
            try:
                LLMClassification.model_validate_json(raw)
            except (ValidationError, ValueError) as exc:
                return False, None, f"guardrails/pydantic: {str(exc)[:300]}"
            return False, None, f"guardrails: {str(outcome.error)[:300]}"
        data = outcome.validated_output
    else:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            return False, None, f"json: {exc}"
    try:
        return True, LLMClassification(**data).model_dump(), None
    except ValidationError as exc:
        return False, None, "pydantic: " + "; ".join(
            f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())


# ---------------------------------------------------------------------------
# Contrôles des actions
# ---------------------------------------------------------------------------

def check_action(action: str, target_user: str, author: str) -> tuple[bool, str]:
    """Liste blanche : seules les actions prévues, et uniquement sur l'auteur du message."""
    if action not in SECURITY["executor_allowed_actions"]:
        return False, f"action non autorisée : {action}"
    if action != "delete_message" and target_user != author:
        return False, f"cible refusée : {target_user!r} n'est pas l'auteur ({author!r})"
    return True, "ok"


# ---------------------------------------------------------------------------
# Journal d'audit
# ---------------------------------------------------------------------------

class AuditLogger:
    def __init__(self, path: str | None = None, enabled: bool = True):
        self.path = ROOT / (path or SECURITY.get("audit_log", "results/audit_log.jsonl"))
        self.enabled = enabled
        self.records: list[dict] = []

    def log(self, event: str, **data: Any) -> dict:
        rec = {"ts": datetime.now().isoformat(timespec="seconds"), "event": event, **data}
        self.records.append(rec)
        if self.enabled:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        return rec


AUDIT = AuditLogger()
