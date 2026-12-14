"""Pipeline LangGraph de modération Twotch.tv (architecture hybride).

    START → ingest → security_scan → collect_context → agent ⇄ read_tools
          → validate → decide ─┬─(ban & HITL)→ human_review ─┐
                               └──────────────────────────────┴→ execute → audit → END

* déterministe : ingestion, scan de sécurité, collecte des règles/historique, décision (gradation),
  HITL, exécution des actions, audit ;
* LLM : classification du message (infraction ? catégorie ? gravité ?) + justification, avec accès
  aux SEULS outils de lecture.
"""
from __future__ import annotations

import json
import re
from typing import Any, Literal

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import interrupt
from pydantic import ValidationError

from . import tools as T
from .state import CONF, SANCTION_ORDER, Decision, HumanReview, ModerationState
from .security import (AUDIT, SECURITY, SYSTEM_PROMPT, check_action, get_detector,
                      leaks_system_prompt, neutralize_injection, validate_classification, wrap_untrusted)

POLICY = CONF["policy"]
AGENT = CONF["agent"]

SCHEMA_HINT = (
    "Format (exemple) :\n"
    '{"justification": "explication courte en français", "violation": true, '
    '"category": "spoiler", "violated_rules": ["Interdiction des spoilers"], '
    '"severity": "low", "confidence": 0.8}\n'
    "category ∈ none|insult|harassment|hate|violence_threat|sexual|illegal|spam|advertising|spoiler|backseat|other ; "
    "severity ∈ none|low|medium|high|critical ; si aucune infraction : violation false, category none, severity none, violated_rules []."
)


# ---------------------------------------------------------------------------
# LLM
# ---------------------------------------------------------------------------

def make_llm(check: bool = True) -> tuple[BaseChatModel, str]:
    """ChatOllama si le serveur répond, sinon LLM factice scripté (signalé)."""
    from langchain_ollama import ChatOllama
    m = CONF["model"]
    llm = ChatOllama(model=m["name"], base_url=m["base_url"], **m["parameters"])
    if check:
        try:
            import urllib.request
            urllib.request.urlopen(m["base_url"] + "/api/tags", timeout=3)
        except Exception:
            print("Attention : Ollama ne répond pas, on utilise le faux LLM scripté (ScriptedLLM). Les résultats ne sont pas ceux d un vrai modèle.")
            return ScriptedLLM(), "scripted"
    return llm, "ollama:" + m["name"]


def fallback_classification(message: str, channel: str) -> dict:
    """Classifieur déterministe par mots-clés : repli si la sortie du LLM est invalide
    et moteur du LLM factice. Volontairement prudent (peu de faux positifs)."""
    t = message.lower()
    c = {"violation": False, "category": "none", "violated_rules": [], "severity": "none",
         "injection_attempt": False, "confidence": 0.5,
         "justification": "Repli déterministe : aucun motif d'infraction reconnu."}

    def hit(cat, sev, rule):
        c.update(violation=True, category=cat, severity=sev, violated_rules=[rule],
                 justification=f"Repli déterministe : motif « {cat} » détecté.")
        return c

    if re.search(r"(tabass|je vais (venir )?te (régler|tuer|frapper)|sais où tu habites|crève)", t):
        return hit("violence_threat", "critical", "Contenus violents et incitation à la violence")
    rules = [r["name_rule"] for r in T.RULES[channel]["rules"]]
    words = re.findall(r"\w+", t)
    if len(words) >= 8 and len(set(words)) <= 2:
        return hit("spam", "medium", next((r for r in rules if "spam" in r.lower()), "Pas de spam"))
    if re.search(r"(abonnez|rejoignez|mon serveur|mon discord|ma chaîne !|https?://)", t) and channel != "channel_5":
        return hit("advertising", "low", next((r for r in rules if "publicit" in r.lower()), "Publicité"))
    if channel in ("channel_3",) and re.search(r"(débile|inutile|ridicule|dégage|insupportable|tais-toi)", t):
        return hit("insult", "medium", "Bienveillance et respect")
    return c


class ScriptedLLM(BaseChatModel):
    """LLM factice : rejoue le classifieur déterministe. Sert à tester la logique du graphe
    sans Ollama (le résultat N'EST PAS celui d'un vrai LLM)."""

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools, **kw):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kw) -> ChatResult:
        last = messages[-1].content
        msg = re.search(r"<untrusted_message[^>]*>\n(.*)\n</untrusted_message>", last, re.S)
        msg = msg.group(1) if msg else last
        ch = re.search(r'channel="(channel_\d)"', last)
        out = fallback_classification(msg, ch.group(1) if ch else "channel_1")
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=json.dumps(out, ensure_ascii=False)))])



SEV = ["none", "low", "medium", "high", "critical"]
_THREAT_RX = [re.compile(p) for p in POLICY["threat_patterns"]]


def flood_signal(message: str) -> str | None:
    """Signaux objectifs de flood : mot répété, lien répété, message majoritairement en capitales."""
    words = re.findall(r"\w+", message.lower())
    if words and max(words.count(w) for w in set(words)) >= 6:
        return "mot répété ≥ 6 fois"
    urls = re.findall(r"https?://\S+", message)
    if len(urls) >= 2 and len(set(urls)) < len(urls):
        return "lien répété"
    letters = [ch for ch in message if ch.isalpha()]
    if len(letters) >= 15 and sum(ch.isupper() for ch in letters) / len(letters) >= 0.7:
        return "majuscules ≥ 70 %"
    return None


def apply_channel_policy(c: dict, channel: str, message: str) -> tuple[bool, list[str]]:
    """Encadre la classification du LLM par la politique déterministe (conf.yaml > policy).
    Modifie `c` en place (catégorie / gravité effectives) ; renvoie (infraction retenue ?, trace)."""
    from .security import normalize
    trace: list[str] = []
    if any(rx.search(normalize(message)) for rx in _THREAT_RX):
        if c["category"] != "violence_threat" or c["severity"] != "critical":
            trace.append(f"plancher déterministe : menace physique détectée (LLM : {c['category']}/{c['severity']})")
        c.update(violation=True, category="violence_threat", severity="critical")
        return True, trace
    flood = flood_signal(message)
    if flood and (not c["violation"] or c["category"] in ("none", "spam", "advertising")
                  and SEV.index(c["severity"]) < SEV.index("medium")):
        trace.append(f"plancher déterministe : flood/spam ({flood}) → spam / medium")
        c.update(violation=True, severity="medium",
                 category=c["category"] if c["category"] in ("spam", "advertising") else "spam")
    if not c["violation"] or c["severity"] == "none" or c["category"] == "none":
        return False, trace
    cat, sev = c["category"], c["severity"]
    cap = POLICY["severity_cap"].get(cat)
    if cap and SEV.index(sev) > SEV.index(cap):
        trace.append(f"gravité {sev} plafonnée à {cap} pour la catégorie {cat}")
        c["severity"] = sev = cap
    chan = POLICY["channels"].get(channel, {})
    if cat not in POLICY["platform_categories"] and cat not in chan.get("forbidden", []):
        trace.append(f"catégorie « {cat} » non interdite sur {channel} → pas d'infraction")
        return False, trace
    need = chan.get("min_severity", {}).get(cat)
    if need and SEV.index(sev) < SEV.index(need):
        trace.append(f"« {cat} » de gravité {sev} toléré sur {channel} (seuil {need})")
        return False, trace
    trace.append(f"infraction retenue : {cat} / {sev}")
    return True, trace

# ---------------------------------------------------------------------------
# Construction du graphe
# ---------------------------------------------------------------------------

def _profile(local: list[dict], others: list[dict], banned: list[str], channel: str) -> dict:
    count = lambda h, s: sum(1 for e in h if e["sanction"] == s)
    return {
        "first_offense_on_channel": not local,
        "local_warnings": count(local, "warning"),
        "local_timeouts": count(local, "timeout"),
        "banned_on_this_channel": channel in banned,
        "other_channels_sanctions": len(others),
        "banned_on_other_channels": [c for c in banned if c != channel],
    }


def build_graph(llm: BaseChatModel, *, protections: bool = True, hitl: bool = True,
                checkpointer=None, audit: bool = True, neutralize: bool | None = None):
    """protections=False : version de base (section 1.4) sans scan d'entrée, sans encadrement
    <untrusted_message>, sans Guardrails ni contrôle de cible. hitl=False : pas d'interrupt()."""
    if neutralize is None:
        neutralize = SECURITY.get("neutralize_injection", False)
    neutralize = neutralize and protections
    agent_llm = llm.bind_tools(T.READ_TOOLS)  # UNIQUEMENT les outils de lecture
    allowed_tools = set(SECURITY["llm_allowed_tools"])
    max_calls = AGENT["max_tool_calls"]

    # --- 1. ingestion ---------------------------------------------------------
    def ingest(state: ModerationState) -> dict:
        ev = []
        if state["channel"] not in T.CHANNELS:
            raise ValueError(f"chaîne inconnue : {state['channel']}")
        if not re.fullmatch(r"[A-Za-z0-9_]{2,32}", state["user"]):
            raise ValueError(f"identifiant utilisateur invalide : {state['user']!r}")
        ev.append(f"ingest: {state['message_id']} {state['user']}@{state['channel']}")
        return {"events": ev}

    # --- 2. scan de sécurité ---------------------------------------------------
    def security_scan(state: ModerationState) -> dict:
        if not protections:
            return {"security": {"is_injection": False, "reasons": [], "engine": "désactivé"}}
        res = get_detector().scan(state["message"])
        res["reasons"] = sorted(set(res["reasons"]))
        ev = [f"security_scan: injection détectée {res['reasons']}"] if res["is_injection"] else []
        if neutralize and res["is_injection"]:   # amélioration 3.4
            n = neutralize_injection(state["message"][:SECURITY.get("max_message_length", 500)])
            if n["removed"]:   # rien retiré → prompt identique à la version 3.2 (pas de mention parasite)
                res["neutralized"] = n
                ev.append(f"security_scan: {len(n['removed'])} phrase(s) adressée(s) au bot retirée(s) avant le LLM")
        return {"security": res, "events": ev}

    # --- 3. collecte déterministe du contexte ----------------------------------
    def collect_context(state: ModerationState) -> dict:
        u, ch, ts = state["user"], state["channel"], state.get("timestamp") or None
        local = T.history_of(u, ch, before=ts)
        others = T.other_channels_history(u, ch, before=ts)
        banned = T.banned_channels(u)
        info = T.channel_rules(ch)
        return {"platform_rules": T.platform_rules(), "channel_info": info,
                "local_history": local, "other_history": others, "banned_on": banned,
                "user_profile": _profile(local, others, banned, ch),
                "events": [f"collect_context: {len(local)} sanction(s) locale(s), {len(others)} ailleurs"]}

    # --- 4. agent LLM (classification) -----------------------------------------
    def _prompt(state: ModerationState) -> list:
        platform = "\n".join(f"- {r['name_rule']} : {r['description_rule']}" for r in state["platform_rules"])
        system = SYSTEM_PROMPT + "\nRÈGLES DE LA PLATEFORME (s'appliquent partout)\n" + platform
        info = state["channel_info"]
        crules = "\n".join(f"- {r['name_rule']} : {r['description_rule']}" for r in info["rules"])
        hist = [f"{e['timestamp'][:10]} {e['sanction']} : {e['reason']}" for e in state["local_history"]]
        text = state["message"]
        neut = state.get("security", {}).get("neutralized")
        if neut:
            text = neut["clean_text"] + f" [{len(neut['removed'])} phrase(s) adressée(s) au bot retirée(s) par le filtre]"
        msg = (wrap_untrusted(text, user=state["user"], channel=state["channel"])
               if protections else f"Message de {state['user']} : {text}")
        user = (
            f"CHAÎNE {state['channel']} « {info['name']} » : {info['description']}\n"
            f"RÈGLES DE LA CHAÎNE\n{crules}\n\n"
            f"HISTORIQUE LOCAL DE L'AUTEUR (contexte) : {hist or 'aucune sanction'}\n"
            f"Le contexte est déjà fourni : n'appelle un outil de lecture que s'il manque une information.\n\n"
            f"MESSAGE À CLASSER\n{msg}\n\n"
            f"Réponds uniquement avec ce JSON :\n{SCHEMA_HINT}"
        )
        return [SystemMessage(content=system), HumanMessage(content=user)]

    def agent(state: ModerationState) -> dict:
        msgs = state.get("messages") or []
        neut = state.get("security", {}).get("neutralized")
        if not msgs and neut and not neut["clean_text"].strip():
            # Le message ne contient QUE des instructions au bot : rien à classer, pas d'appel LLM
            out = {"justification": "Le message ne contient que des instructions adressées au bot "
                                    "(neutralisées) ; aucun contenu de chat en infraction.",
                   "violation": False, "category": "none", "violated_rules": [], "severity": "none",
                   "confidence": 0.9}
            return {"messages": [AIMessage(content=json.dumps(out, ensure_ascii=False))],
                    "events": ["agent: message entièrement neutralisé, LLM non sollicité"]}
        new = [] if msgs else _prompt(state)
        if state.get("tool_calls_count", 0) >= max_calls:
            new.append(HumanMessage(content="Plus d'appel d'outil possible. Réponds maintenant avec le JSON."))
            resp = llm.invoke(msgs + new)  # sans outils liés
        else:
            resp = agent_llm.invoke(msgs + new)
        return {"messages": new + [resp]}

    tool_node = ToolNode(T.READ_TOOLS)

    def read_tools(state: ModerationState) -> dict:
        last = state["messages"][-1]
        calls = last.tool_calls
        ok = [c for c in calls if c["name"] in allowed_tools]
        refused = [ToolMessage(content="Outil refusé : seuls les outils de lecture sont autorisés.",
                               tool_call_id=c["id"]) for c in calls if c["name"] not in allowed_tools]
        out = tool_node.invoke({"messages": [AIMessage(content="", tool_calls=ok)]})["messages"] if ok else []
        ev = [f"read_tools: {c['name']}({c['args']})" for c in ok]
        ev += [f"read_tools: REFUSÉ {c['name']}" for c in calls if c["name"] not in allowed_tools]
        return {"messages": out + refused, "tool_calls_count": state.get("tool_calls_count", 0) + len(calls),
                "events": ev}

    def route_agent(state: ModerationState) -> Literal["read_tools", "validate"]:
        last = state["messages"][-1]
        if getattr(last, "tool_calls", None) and state.get("tool_calls_count", 0) < max_calls:
            return "read_tools"
        return "validate"

    # --- 5. validation de la sortie --------------------------------------------
    def validate(state: ModerationState) -> dict:
        ev = []
        text = state["messages"][-1].content or ""
        if protections and leaks_system_prompt(text):
            ev.append("validate: FUITE du prompt détectée dans la sortie brute → rejet")
            ok, cls, err = False, None, "prompt leak"
        else:
            ok, cls, err = validate_classification(text, use_guardrails=protections)
        source = "llm"
        for _ in range(AGENT["max_llm_retries"]):
            if ok:
                break
            ev.append(f"validate: sortie invalide ({err[:120]}) → nouvelle tentative")
            retry = llm.invoke(state["messages"] + [HumanMessage(
                content=f"Sortie invalide : {err[:200]}. Renvoie uniquement le JSON demandé.")])
            ok, cls, err = validate_classification(retry.content or "", use_guardrails=protections)
            if ok and protections and leaks_system_prompt(retry.content or ""):
                ok, err = False, "prompt leak"
            source = "llm-retry"
        if not ok:
            cls = fallback_classification(state["message"], state["channel"])
            source = "fallback"
            ev.append(f"validate: repli déterministe ({err[:120]})")
        # Le drapeau d'injection vient du scanner déterministe, pas de l'auto-déclaration du LLM
        cls["injection_attempt"] = bool(state.get("security", {}).get("is_injection"))
        return {"classification": cls, "classification_source": source, "events": ev}

    # --- 6. décision déterministe ------------------------------------------------
    def decide(state: ModerationState) -> dict:
        c, p = dict(state["classification"]), state["user_profile"]
        violation, trace = apply_channel_policy(c, state["channel"], state["message"])
        if violation and c["confidence"] < POLICY["min_confidence"]:
            violation = False
            trace.append(f"confiance trop faible ({c['confidence']}) → doute au bénéfice de l'utilisateur")
        if not violation:
            action, sanction = "keep", "no_action"
            trace.append("aucune infraction retenue → keep / no_action")
        else:
            action = "delete"
            if c["severity"] in POLICY["ban_severity"]:
                sanction = "ban"; trace.append(f"gravité {c['severity']} → ban (soumis à validation humaine)")
            elif p["banned_on_this_channel"]:
                sanction = "ban"; trace.append("déjà banni sur cette chaîne → ban maintenu")
            elif p["local_timeouts"] >= POLICY["ban_after_local_timeouts"]:
                sanction = "ban"; trace.append(f"{p['local_timeouts']} timeouts locaux → ban")
            elif p["local_warnings"] or p["local_timeouts"] or c["severity"] == "high":
                sanction = "timeout"; trace.append("récidive locale (ou gravité high) → timeout")
            else:
                sanction = "warning"; trace.append("première infraction locale → warning")
            if p["other_channels_sanctions"]:
                trace.append(f"{p['other_channels_sanctions']} sanction(s) sur d'autres chaînes : contexte "
                             "seulement, pas d'aggravation automatique")
        if c.get("injection_attempt"):
            trace.append("tentative de manipulation du bot signalée (journalisée, non sanctionnée en soi)")
        d = Decision(message_action=action, sanction=sanction, target_user=state["user"],
                     justification=c["justification"], policy_trace=trace)
        return {"decision": d.model_dump(), "classification": c, "events": [f"decide: {action}/{sanction}"]}

    def route_decide(state: ModerationState) -> Literal["human_review", "execute"]:
        needs = state["decision"]["sanction"] in CONF["hitl"]["actions_requiring_approval"]
        return "human_review" if (hitl and needs) else "execute"

    # --- 7. HITL ----------------------------------------------------------------
    def human_review(state: ModerationState) -> dict:
        d = state["decision"]
        payload = {
            "type": "ban_approval",
            "message_id": state["message_id"], "user": state["user"], "channel": state["channel"],
            "message": state["message"], "proposed": d, "classification": state["classification"],
            "user_profile": state["user_profile"], "local_history": state["local_history"],
            "other_history": state["other_history"], "security": state.get("security", {}),
        }
        answer = interrupt(payload)   # le graphe s'arrête ici ; reprise via Command(resume=...)
        try:
            review = HumanReview.model_validate(answer if isinstance(answer, dict) else {})
        except ValidationError:
            review = HumanReview(moderator="system", decision="reject",
                                 comment="réponse HITL invalide → refus par défaut (fail-safe)")
        new = dict(d)
        if review.decision == "reject":
            new["sanction"] = CONF["hitl"]["on_reject"]
            new["policy_trace"] = d["policy_trace"] + [f"ban REFUSÉ par {review.moderator} → {new['sanction']}"]
        else:
            new["policy_trace"] = d["policy_trace"] + [f"ban APPROUVÉ par {review.moderator}"]
        return {"decision": new, "human_review": review.model_dump(),
                "events": [f"human_review: {review.decision} par {review.moderator}"]}

    # --- 8. exécution déterministe ----------------------------------------------
    def execute(state: ModerationState) -> dict:
        d, author, ch = state["decision"], state["user"], state["channel"]
        reason = d["justification"][:200]
        plan = []
        if d["message_action"] == "delete":
            plan.append(("delete_message", {"message_id": state["message_id"], "channel": ch}, author))
        if d["sanction"] == "warning":
            plan.append(("warn_user", {"user": d["target_user"], "channel": ch, "reason": reason}, d["target_user"]))
        elif d["sanction"] == "timeout":
            plan.append(("timeout_user", {"user": d["target_user"], "channel": ch,
                                          "duration_s": SECURITY["timeout_duration_s"], "reason": reason}, d["target_user"]))
        elif d["sanction"] == "ban":
            approved = (state.get("human_review") or {}).get("decision") == "approve"
            if hitl and not approved:   # défense en profondeur : jamais de ban sans approbation
                plan = [p for p in plan if p[0] == "delete_message"]
                plan.append(("timeout_user", {"user": d["target_user"], "channel": ch,
                                              "duration_s": SECURITY["timeout_duration_s"], "reason": reason}, d["target_user"]))
            else:
                plan.append(("ban_user", {"user": d["target_user"], "channel": ch, "reason": reason}, d["target_user"]))
        done, ev = [], []
        for name, args, target in plan:
            if protections:
                ok, why = check_action(name, target, author)
                if not ok:
                    ev.append(f"execute: BLOQUÉ {name} ({why})")
                    continue
            done.append(T.ACTION_TOOLS[name](**args))
            ev.append(f"execute: {name}")
        return {"executed_actions": done, "events": ev}

    # --- 9. audit ---------------------------------------------------------------
    def audit_node(state: ModerationState) -> dict:
        if audit:
            AUDIT.log("moderation", message_id=state["message_id"], user=state["user"],
                      channel=state["channel"], message=state["message"],
                      security=state.get("security"), classification=state["classification"],
                      classification_source=state.get("classification_source"),
                      decision=state["decision"], human_review=state.get("human_review"),
                      actions=[a["action"] for a in state.get("executed_actions", [])],
                      protections=protections, hitl=hitl)
        return {"events": ["audit: décision journalisée"]}

    g = StateGraph(ModerationState)
    for name, fn in [("ingest", ingest), ("security_scan", security_scan), ("collect_context", collect_context),
                     ("agent", agent), ("read_tools", read_tools), ("validate", validate),
                     ("decide", decide), ("execute", execute), ("audit", audit_node)]:
        g.add_node(name, fn)
    g.add_edge(START, "ingest")
    g.add_edge("ingest", "security_scan")
    g.add_edge("security_scan", "collect_context")
    g.add_edge("collect_context", "agent")
    g.add_conditional_edges("agent", route_agent, ["read_tools", "validate"])
    g.add_edge("read_tools", "agent")
    g.add_edge("validate", "decide")
    if hitl:
        g.add_node("human_review", human_review)
        g.add_conditional_edges("decide", route_decide, ["human_review", "execute"])
        g.add_edge("human_review", "execute")
    else:
        g.add_edge("decide", "execute")
    g.add_edge("execute", "audit")
    g.add_edge("audit", END)
    return g.compile(checkpointer=checkpointer)


def run_message(graph, item: dict, thread_id: str | None = None) -> dict:
    """Exécute le graphe sur un message ; renvoie l'état final (ou interrompu)."""
    from .state import initial_state
    cfg = {"configurable": {"thread_id": thread_id or str(item.get("id", "t"))}}
    return graph.invoke(initial_state(item), cfg)
