"""The agent loop: Claude on Bedrock (Canada-only inference profile) with tools.

The model chooses which tools to call and writes the explanation. Facts,
sources, tool-call records, flags, charts, and action cards are built here
from what the tools actually returned.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import date
from typing import Any

from .. import formatting as fmt
from ..actions import build_action
from .prompts import submit_schema, system_prompt
from .tools import TOOLSETS, AgentContext

log = logging.getLogger("northwind.agent")

SUBMIT = "submit_response"
MAX_ROUNDS = 8

STATUS_LABELS = {
    "pending_deposit": {"en": "Waiting for recipient to deposit", "fr": "En attente du dépôt par le destinataire"},
    "processing": {"en": "Processing", "fr": "En traitement"},
    "in_transit": {"en": "In transit", "fr": "En transit"},
    "delivered": {"en": "Delivered", "fr": "Livrée"},
    "deposited": {"en": "Deposited", "fr": "Déposé"},
    "completed": {"en": "Completed", "fr": "Terminée"},
}
PROVINCES_FR = {"QC": "Québec", "ON": "Ontario", "AB": "Alberta", "NS": "Nouvelle-Écosse",
                "BC": "Colombie-Britannique", "MB": "Manitoba"}
TYPE_LABELS = {"cheque_book": {"en": "Cheque book", "fr": "Carnet de chèques"},
               "document_request": {"en": "Document request", "fr": "Demande de document"}}


class AgentError(RuntimeError):
    pass


def _fact(label_en: str, label_fr: str, value: dict[str, str]) -> dict[str, Any]:
    return {"label": {"en": label_en, "fr": label_fr}, "value": value}


def _same(v: str) -> dict[str, str]:
    return {"en": v, "fr": v}


def order_facts(order: dict[str, Any]) -> list[dict[str, Any]]:
    raw_status = order.get("status", "")
    status = STATUS_LABELS.get(raw_status, _same(raw_status))
    facts = [_fact("Order", "Commande", _same(order["id"]))]
    if order["type"] == "etransfer":
        facts += [_fact("Amount", "Montant", fmt.bilingual_money(order["amount_cents"])),
                  _fact("Sent", "Envoyé", fmt.bilingual_moment(order["sent_at"])),
                  _fact("Status", "État", status)]
        if order.get("status") == "pending_deposit":
            facts.append(_fact("Expires", "Expire", fmt.bilingual_day(date.fromisoformat(order["expires_on"]))))
    elif order["type"] == "replacement_card":
        facts.append(_fact("Ordered", "Commandée", fmt.bilingual_day(date.fromisoformat(order["ordered_on"]))))
        if order.get("mailed_on"):
            mailed = fmt.bilingual_day(date.fromisoformat(order["mailed_on"]))
            if order.get("delivery_method") == "regular_mail":
                mailed = {"en": mailed["en"] + ", regular mail", "fr": mailed["fr"] + ", courrier ordinaire"}
            facts.append(_fact("Mailed", "Postée", mailed))
        if order.get("status") in {"in_transit", "processing"} and not order.get("activated"):
            status = {"en": status["en"] + ", not activated", "fr": status["fr"] + ", non activée"}
        facts.append(_fact("Status", "État", status))
        prov = order.get("deliver_province", "")
        city = order.get("deliver_city", "")
        facts.append(_fact("Deliver to", "Livraison",
                           {"en": f"{city}, {prov} (address on file)",
                            "fr": f"{city} ({PROVINCES_FR.get(prov, prov)}), adresse au dossier"}))
    else:
        label = TYPE_LABELS.get(order["type"], _same(order["type"]))
        facts += [_fact("Type", "Type", label),
                  _fact("Ordered", "Commandée", fmt.bilingual_day(date.fromisoformat(order["ordered_on"]))),
                  _fact("Status", "État", status)]
    return facts


def _messages(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    msgs: list[dict[str, Any]] = []
    for turn in history:
        role = "user" if turn.get("role") == "user" else "assistant"
        text = str(turn.get("text") or "").strip()
        if not text:
            continue
        if msgs and msgs[-1]["role"] == role:
            msgs[-1]["content"][0]["text"] += "\n\n" + text
        else:
            msgs.append({"role": role, "content": [{"text": text}]})
    while msgs and msgs[0]["role"] != "user":
        msgs.pop(0)
    if not msgs or msgs[-1]["role"] != "user":
        raise AgentError("the conversation must end with a staff question")
    return msgs


def run(kind: str, ctx: AgentContext, history: list[dict[str, Any]], client: Any, model_id: str) -> dict[str, Any]:
    started = time.monotonic()
    tools = {t.name: t for t in TOOLSETS[kind]}
    specs = [{"toolSpec": {"name": t.name, "description": t.description, "inputSchema": {"json": t.schema}}}
             for t in tools.values()]
    specs.append({"toolSpec": {"name": SUBMIT, "description": "Submit the final answer for staff.",
                               "inputSchema": {"json": submit_schema(kind)}}})
    messages = _messages(history)
    system = system_prompt(kind, ctx.case, ctx.business_date)
    usage = {"inputTokens": 0, "outputTokens": 0}
    final: dict[str, Any] | None = None
    nudged = False
    for _ in range(MAX_ROUNDS):
        resp = client.converse(
            modelId=model_id, system=[{"text": system}], messages=messages,
            toolConfig={"tools": specs, "toolChoice": {"auto": {}}},
            inferenceConfig={"maxTokens": 3000})
        for k in usage:
            usage[k] += resp.get("usage", {}).get(k, 0)
        message = resp["output"]["message"]
        # Bedrock rejects empty content when a model reply is replayed.
        message = {**message, "content": [c for c in message.get("content", [])
                                          if "text" not in c or c["text"].strip()]}
        if message["content"]:
            messages.append(message)
        uses = [c["toolUse"] for c in message.get("content", []) if "toolUse" in c]
        if not uses:
            if nudged:
                text = " ".join(c.get("text", "") for c in message.get("content", [])).strip()
                final = {"answer_en": text or "I could not generate an answer. Please rephrase your question.",
                         "answer_fr": text or "Je n'ai pas pu générer de réponse. Veuillez reformuler votre question.",
                         "proposed_action": "none", "draft_reply": ""}
                break
            nudged = True
            nudge = {"text": f"Call {SUBMIT} now with your answer."}
            if messages[-1]["role"] == "user":
                messages[-1]["content"].append(nudge)
            else:
                messages.append({"role": "user", "content": [nudge]})
            continue
        results = []
        for use in uses:
            if use["name"] == SUBMIT:
                final = use.get("input") or {}
                continue
            tool = tools.get(use["name"])
            if tool is None:
                payload, status = {"status": "error", "message": "unknown tool"}, "error"
            else:
                call = tool.run(ctx, use.get("input") or {})
                ctx.calls.append(call)
                payload, status = call.model_result, ("error" if call.status == "error" else "success")
            results.append({"toolResult": {"toolUseId": use["toolUseId"],
                                           "content": [{"json": payload}], "status": status}})
        if final is not None:
            break
        messages.append({"role": "user", "content": results})
    if final is None:
        raise AgentError("the model did not finish within the tool-call budget")
    out = assemble(kind, ctx, final)
    out.update({"model": model_id, "usage": usage, "latency_ms": int((time.monotonic() - started) * 1000)})
    log.info(json.dumps({"event": "agent_run", "agent": kind, "tools": [c.display for c in ctx.calls],
                         "denied": sorted(ctx.denied), "latency_ms": out["latency_ms"], **usage}))
    return out


def assemble(kind: str, ctx: AgentContext, final: dict[str, Any]) -> dict[str, Any]:
    sources: list[str] = []
    for call in ctx.calls:
        if call.status in {"ok", "denied"}:
            for s in call.sources:
                if s not in sources:
                    sources.append(s)
    out: dict[str, Any] = {
        "agent": kind,
        "answer": {"en": str(final.get("answer_en", "")).strip(), "fr": str(final.get("answer_fr", "")).strip()},
        "sources": sources,
        "tool_calls": [c.public() for c in ctx.calls],
        "audit": [{"actor": f"{kind}-agent", "text": c.audit} for c in ctx.calls if c.audit],
        "denied": sorted(ctx.denied)[0] if ctx.denied else None,
    }
    if kind == "support":
        nxt = {"en": str(final.get("next_step_en") or "").strip(), "fr": str(final.get("next_step_fr") or "").strip()}
        out["next_step"] = nxt if nxt["en"] or nxt["fr"] else None
        primary = ctx.orders_read.get(str(final.get("primary_order_id") or "").upper())
        if primary is None and len(ctx.orders_read) == 1:
            primary = next(iter(ctx.orders_read.values()))
        out["facts"] = order_facts(primary) if primary else []
        draft = str(final.get("draft_reply") or "").strip()
        lang = (ctx.case.get("customer") or {}).get("language", "en")
        out["draft_reply"] = {"language": lang, "text": draft} if draft else None
        code = str(final.get("proposed_action") or "none")
        target = ctx.orders_read.get(str(final.get("action_order_id") or "").upper()) or primary
        action = build_action(code, target) if code != "none" else None
        out["proposed_action"] = action
        if action:
            out["audit"].append({"actor": "support-agent",
                                 "text": {"en": "Proposed an action; waiting for approval",
                                          "fr": "A proposé une action; en attente d'approbation"}})
    else:
        out["visuals"] = ctx.visuals
    return out
