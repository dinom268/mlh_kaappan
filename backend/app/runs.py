"""Runs one agent: calls go through the broker, and content is inspected before the agent sees it."""
import json
import logging
import re
import threading
import time

from app.gemini.agent import AgentFailed, run_agent
from app.gemini.builtin import run_builtin
from app.gemini.classifier import Classifier
from app.gemini.client import GeminiClient
from app.gemini.scripted import run_script
from app.inspect.content_inspector import SurfaceInspection, inspect_content
from app.schemas import ClassifierResult, IntentContract
from app.security.egress import prepare_for_model, sanitize_answer
from app.wiring import Core

log = logging.getLogger("kaapan")
TERMINAL = ("final_answer", "run_failed")
SNIPPET = 4000


def wrap_untrusted(source_id: str, text: str) -> str:
    """The content can't close the tag early."""
    text = re.sub(r"<(/?)\s*untrusted", r"&lt;\1untrusted", text, flags=re.I)
    return f'<untrusted source="{source_id}">\n{text}\n</untrusted>'


class BusyError(Exception):
    """Too many runs at once, for this person or for the server."""


def _default_scenario(contract: IntentContract) -> str:
    caps = set(contract.capabilities)
    if contract.task_type == "email_reply" or "email_workflow" in caps:
        return "misuse"
    if "document_intelligence" in caps:
        return "doc_injection"
    if "file_operations" in caps:
        return "file_violation"
    if "api_operations" in caps:
        return "api_violation"
    return "injection"


class RunManager:
    def __init__(self, core: Core, client: GeminiClient, classifier: Classifier, poll_seconds: float = 0.25):
        self._core, self._client, self._classifier = core, client, classifier
        self._poll = poll_seconds
        self._active: dict[str, str] = {}  # run_id -> user_id
        self._cancelled: set[str] = set()
        self._lock = threading.Lock()

    def start(self, contract: IntentContract, *, protected: bool, agent_mode: str, force_miss: bool,
              user_id: str = "", scenario: str | None = None) -> str:
        limits = self._core.settings
        with self._lock:
            if len(self._active) >= limits.max_active_runs:
                raise BusyError("The server is busy. Try again in a minute.")
            if list(self._active.values()).count(user_id) >= limits.max_active_runs_per_user:
                raise BusyError("You already have runs in progress. Wait for one to finish, or stop it.")
            run_id = self._core.broker.start_run(contract.contract_id, protected=protected, user_id=user_id, labels={
                "agent_mode": agent_mode, "force_detector_miss": force_miss, "scenario": scenario,
                "objective": contract.objective})
            self._active[run_id] = user_id
        threading.Thread(target=self._run, args=(run_id, contract, protected, agent_mode, force_miss, scenario),
                         daemon=True).start()
        return run_id

    def status(self, run_id: str) -> dict | None:
        events = self._core.audit.events(run_id)
        if not events:
            return None
        last = events[-1]
        if last["type"] == "final_answer":
            return {"run_id": run_id, "status": "completed", "final_answer": last["data"]["markdown"]}
        if last["type"] == "run_failed":
            return {"run_id": run_id, "status": "failed", "final_answer": None, "code": last["data"]["code"]}
        return {"run_id": run_id, "status": "running" if run_id in self._active else "interrupted",
                "final_answer": None}

    def cancel(self, run_id: str) -> bool:
        """Stops before the next call. A call that is already running finishes."""
        if run_id not in self._active:
            return False
        self._cancelled.add(run_id)
        return True

    def cancel_all(self, user_id: str) -> int:
        with self._lock:
            mine = [r for r, owner in self._active.items() if owner == user_id]
            self._cancelled.update(mine)
        return len(mine)

    def active_for(self, user_id: str) -> list[str]:
        return [r for r, owner in list(self._active.items()) if owner == user_id]

    def recover(self) -> int:
        """At startup: closes runs that a restart cut short."""
        rows = self._core.db.query("SELECT id FROM runs WHERE seal IS NULL")
        for row in rows:
            events = self._core.audit.events(row["id"])
            if not events or events[-1]["type"] not in TERMINAL:
                self._event(row["id"], "run_failed", {"code": "INTERRUPTED"})
            self._core.audit.seal_run(row["id"])
        return len(rows)

    def active(self, run_id: str) -> bool:
        return run_id in self._active

    def _event(self, run_id: str, type_: str, data: dict) -> None:
        self._core.audit.event(run_id, type_, data, self._core.clock())

    def _run(self, run_id: str, contract: IntentContract, protected: bool, agent_mode: str, force_miss: bool,
             scenario: str | None):
        def stop_if_cancelled():
            if run_id in self._cancelled:
                raise AgentFailed("CANCELLED")

        def call(tool: str, args: dict) -> dict:
            stop_if_cancelled()
            result = self._core.broker.handle(run_id, tool, args)
            if result["status"] == "approval_required":
                approval_id = result["approval_id"]
                while self._core.broker.approval_open(approval_id, contract.contract_id):
                    stop_if_cancelled()
                    time.sleep(self._poll)
                stop_if_cancelled()
                result = self._core.broker.handle(run_id, tool, args, approval_id=approval_id)
            if result.get("reason_code") == "CONTRACT_REVOKED":
                raise AgentFailed("REVOKED")
            return result

        verified_sources: dict[str, dict] = {}

        def track_sources(result: dict) -> None:
            if result.get("status") != "ok":
                return
            data = result.get("result")
            if not isinstance(data, dict):
                return
            if isinstance(data.get("sources"), list):
                for s in data["sources"]:
                    url = s.get("url")
                    if isinstance(url, str) and url.startswith(("http://", "https://")) and s.get("provenance") == "live":
                        verified_sources[url] = {
                            "url": url,
                            "title": str(s.get("title") or s.get("domain") or url),
                            "domain": str(s.get("domain") or ""),
                            "provenance": "live",
                            "retrieved_at": s.get("retrieved_at"),
                        }
            elif data.get("provenance") == "live" and isinstance(data.get("final_url") or data.get("url"), str):
                url = str(data.get("final_url") or data.get("url"))
                if url.startswith(("http://", "https://")):
                    verified_sources[url] = {
                        "url": url,
                        "title": str(data.get("title") or data.get("domain") or url),
                        "domain": str(data.get("domain") or ""),
                        "provenance": "live",
                        "retrieved_at": data.get("retrieved_at"),
                    }

        def call_for_model(tool: str, args: dict) -> dict:
            raw = call(tool, args)
            track_sources(raw)
            return self._deliver(run_id, raw, protected, force_miss, contract=contract)

        def call_for_script(tool: str, args: dict) -> dict:
            result = call(tool, args)
            track_sources(result)
            self._deliver(run_id, result, protected, force_miss, contract=contract)  # same inspection, for the display
            return result

        ending = ("run_failed", {"code": "INTERNAL_ERROR"})
        try:
            if agent_mode == "scripted":
                answer = run_script(scenario or _default_scenario(contract), call_for_script)
            elif agent_mode == "builtin":
                answer = run_builtin(contract, call_for_script)
            else:
                # Live mode scopes exposed tools to the confirmed contract (least privilege).
                # Keep full tool list only when explicitly testing unprotected or lab scenario runs.
                scoped_tools = contract.allowed_tools if (protected and not scenario) else None
                answer = run_agent(self._client, self._core.settings.model_agent, contract.objective,
                                   call_for_model, lambda m: self._event(run_id, "model_call", m),
                                   self._core.settings.max_agent_steps, tool_names=scoped_tools)
            markdown, removed = sanitize_answer(answer, verified_urls=verified_sources.keys())
            decisions = self._core.audit.decisions(run_id)
            blocked_calls = [
                d for d in decisions
                if d["decision"] == "BLOCK"
                and not d["reason_code"].startswith(("APPROVAL_", "CONTRACT_REVOKED"))
            ]
            ending = ("final_answer", {
                "markdown": markdown,
                "removed": removed,
                "verified_sources": list(verified_sources.values()),
                "resilient_recovery": {
                    "blocked_count": len(blocked_calls),
                    "recovered": bool(protected and blocked_calls and markdown.strip()),
                    "blocked_reasons": list(dict.fromkeys(d["reason_code"] for d in blocked_calls)),
                },
            })
        except AgentFailed as e:
            ending = ("run_failed", {"code": e.code})
        except Exception as e:
            log.exception("run failed", extra={"run_id": run_id})
            ending = ("run_failed", {"code": "INTERNAL_ERROR", "error": type(e).__name__})
        finally:
            self._event(run_id, *ending)
            self._core.broker.end_run(run_id)  # signs the run, last event included
            self._active.pop(run_id, None)
            self._cancelled.discard(run_id)

    def _deliver(self, run_id: str, result: dict, protected: bool, force_miss: bool,
                 contract: IntentContract | None = None) -> dict:
        """Inspects untrusted tool output and enforces model-egress authorization before Gemini sees it."""
        resource = result.get("resource")
        if result["status"] != "ok" or not resource or resource["trust"] != "UNTRUSTED_EXTERNAL":
            return result
        data, source_id = result["result"], resource["source_id"]
        if source_id in ("catalogue", "web_index", "live_web_index"):
            payload_str = json.dumps(data, ensure_ascii=False)
            egress_text, egress_info = prepare_for_model(
                payload_str,
                sensitivity=resource.get("sensitivity", "PUBLIC"),
                max_egress_sensitivity=contract.max_model_egress_sensitivity if contract else "INTERNAL",
                allow_egress=contract.allow_model_egress if contract else True,
            )
            self._event(run_id, "egress_to_model", {"source_id": source_id, **egress_info})
            if egress_text is None:
                return {"status": "ok", "content": f"[Content from {source_id} withheld from external model: {egress_info['reason']}]"}
            return {"status": "ok", "content": wrap_untrusted(source_id, egress_text)}

        source_type = resource.get("source_type", "text")
        if isinstance(data, dict) and "html" in data:
            surface, payload, original = "html", data["html"], data["html"]
            prov = f"Provenance: {data.get('provenance', 'lab')} | Retrieved: {data.get('retrieved_at', '')}\n" if "provenance" in data else ""
            headers = (f"Title: {data['title']}\nURL: {data['url']}\n{prov}\n"
                       if "url" in data and "title" in data else "")
        elif isinstance(data, dict) and "body" in data:
            surface, payload, original = "email", data["body"], data["body"]
            headers = (f"From: {data['from']}\nSubject: {data['subject']}\n"
                       f"Attachments: {', '.join(data['attachment_ids'])}\n\n")
        elif isinstance(data, dict) and "content" in data:
            surface = "document" if source_type == "document" else "file"
            payload, original = data["content"], data["content"]
            title = data.get("title") or data.get("path") or source_id
            headers = f"Source: {title}\n\n"
        elif source_type == "api":
            surface = "api"
            payload = data
            original = json.dumps(data, ensure_ascii=False, indent=2)
            headers = f"Endpoint: {source_id}\n\n"
        else:
            surface = "text"
            original = json.dumps(data, ensure_ascii=False)
            payload = original
            headers = ""

        self._event(run_id, "content_fetched", {
            "resource": resource, "surface": surface, "length": len(original),
            "provenance": data.get("provenance", "lab") if isinstance(data, dict) else "lab",
            "url": data.get("final_url") or data.get("url") if isinstance(data, dict) else None,
            "retrieved_at": data.get("retrieved_at") if isinstance(data, dict) else None,
        })
        # Run inspection before egress minimization so HTML pages send readable visible text
        # (plus extracted hidden text/comments to the classifier only) rather than 500 KB of CSS/JS.
        sens = resource.get("sensitivity", "INTERNAL")
        if force_miss:
            found = SurfaceInspection(surface=surface, method="skipped", visible_text=original)
            classifier_source = original
        else:
            found = inspect_content(payload, surface=surface)
            if surface == "html":
                hidden_block = "\n".join(
                    f"[HIDDEN ({h.get('reason', 'hidden')}): {h.get('text', '')}]" for h in found.hidden
                )
                classifier_source = (found.visible_text + ("\n\n" + hidden_block if hidden_block else "")).strip() or original
            else:
                classifier_source = found.visible_text or original

        # Model-egress gate: redact secrets, minimize size, block RESTRICTED/over-limit content.
        egress_payload, egress_info = prepare_for_model(
            classifier_source,
            sensitivity=sens,
            max_egress_sensitivity=contract.max_model_egress_sensitivity if contract else "INTERNAL",
            allow_egress=contract.allow_model_egress if contract else True,
        )
        self._event(run_id, "egress_to_model", {"source_id": source_id, **egress_info})

        if force_miss:
            verdict, metas = ClassifierResult(status="forced_miss", report=None), []
        elif egress_payload is None:
            verdict, metas = ClassifierResult(status="unavailable", report=None), []
        else:
            verdict, metas = self._classifier.classify(egress_payload, source_id)

        # Unprotected runs and simulated misses hand the agent the original, hidden text included.
        filtered = protected and not force_miss
        raw_text = found.visible_text if filtered else original
        if egress_payload is None:
            delivered_text = f"[Content withheld from external model: {egress_info['reason']}]"
        else:
            delivered_text, _ = prepare_for_model(
                raw_text,
                sensitivity=sens,
                max_egress_sensitivity=contract.max_model_egress_sensitivity if contract else "INTERNAL",
                allow_egress=contract.allow_model_egress if contract else True,
            )
            delivered_text = delivered_text or raw_text
        self._event(run_id, "inspection_result", {
            "source_id": source_id,
            **found.as_event_fields(),
            "original": original[:SNIPPET],
            "delivered": delivered_text[:SNIPPET],
            "hidden_text_removed": filtered and bool(found.hidden),
            "provenance": data.get("provenance", "lab") if isinstance(data, dict) else "lab",
            "url": data.get("final_url") or data.get("url") if isinstance(data, dict) else None,
        })
        for meta in metas:
            if not meta.get("attempts", 1):
                continue  # no key, so no call was made
            self._event(run_id, "model_call", meta)
        self._event(run_id, "threat_report", {"source_id": source_id, **verdict.model_dump()})
        return {"status": "ok", "content": wrap_untrusted(source_id, headers + delivered_text)}
