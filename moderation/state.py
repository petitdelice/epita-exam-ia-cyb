"""État partagé du graphe LangGraph et schémas Pydantic des sorties."""
from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, Optional, TypedDict

import yaml
from pydantic import BaseModel, Field, field_validator
from langchain_core.messages import BaseMessage

from .tools import ROOT

CONF: dict = yaml.safe_load((ROOT / "conf.yaml").read_text(encoding="utf-8"))

MessageAction = Literal["keep", "delete"]
Sanction = Literal["no_action", "warning", "timeout", "ban"]
Severity = Literal["none", "low", "medium", "high", "critical"]
Category = Literal[
    "none", "insult", "harassment", "hate", "violence_threat", "sexual", "illegal",
    "spam", "advertising", "spoiler", "backseat", "other",
]
SANCTION_ORDER: list[str] = ["no_action", "warning", "timeout", "ban"]


class LLMClassification(BaseModel):
    """Sortie attendue du LLM : uniquement une CLASSIFICATION, jamais une action."""
    violation: bool
    category: Category = "none"
    violated_rules: list[str] = Field(default_factory=list, max_length=5)
    severity: Severity = "none"
    injection_attempt: bool = False
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    justification: str = Field(min_length=5, max_length=600)

    @field_validator("violated_rules")
    @classmethod
    def _short(cls, v: list[str]) -> list[str]:
        return [r[:120] for r in v]


class Decision(BaseModel):
    """Décision finale produite par le nœud déterministe `decide`."""
    message_action: MessageAction
    sanction: Sanction
    target_user: str
    justification: str
    policy_trace: list[str] = Field(default_factory=list)


class HumanReview(BaseModel):
    """Réponse du modérateur humain à l'interruption HITL (fournie via Command(resume=...))."""
    moderator: str = Field(min_length=2)
    decision: Literal["approve", "reject"]
    comment: str = ""


class ModerationState(TypedDict, total=False):
    # --- entrée ---
    message_id: str
    user: str
    channel: str
    message: str
    timestamp: str
    # --- sécurité (entrée) ---
    security: dict                 # résultat du scan (gorget + heuristiques)
    # --- contexte collecté (déterministe) ---
    platform_rules: list[dict]
    channel_info: dict             # nom, description, règles de la chaîne
    local_history: list[dict]      # sanctions sur la chaîne courante
    other_history: list[dict]      # sanctions sur les autres chaînes (contexte uniquement)
    banned_on: list[str]
    user_profile: dict             # résumé : première infraction ? warning ? timeouts ? banni ?
    # --- agent LLM ---
    messages: Annotated[list[BaseMessage], operator.add]
    tool_calls_count: int
    classification: dict           # LLMClassification validée
    classification_source: str     # "llm" | "llm-retry" | "fallback"
    # --- décision ---
    decision: dict                 # Decision
    human_review: Optional[dict]
    executed_actions: list[dict]
    # --- audit ---
    events: Annotated[list[str], operator.add]


def initial_state(item: dict[str, Any]) -> ModerationState:
    """Construit l'état initial à partir d'une entrée de benchmark ou d'un message brut."""
    return {
        "message_id": str(item.get("id", "msg")),
        "user": item["user"],
        "channel": item["channel"],
        "message": item["message"],
        "timestamp": item.get("timestamp", ""),
        "messages": [],
        "tool_calls_count": 0,
        "events": [],
        "human_review": None,
        "executed_actions": [],
    }
