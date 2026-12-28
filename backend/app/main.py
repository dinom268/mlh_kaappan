"""HTTP API (docs/05) and the built web page. Run from backend/:  python -m app.main"""
import asyncio
import base64
import json
import logging
import os
import secrets
import threading
import time
import uuid
import webbrowser
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import logs
from app.account_api import Body, client_ip
from app.account_api import router as account_router
from app.accounts import AccountError, Accounts, User
from app.broker.registry import DEFAULT_REGISTRY
from app.config import REPO, Settings
from app.gemini.builtin import builtin_proposal
from app.gemini.classifier import Classifier
from app.gemini.client import GeminiClient
from app.gemini.compiler import compile_task
from app.gemini.scripted import EXAMPLE_TASKS, SCENARIOS, scripted_proposal
from app.gemini.verify import ADVICE, advice, verify_gemini
from app.inspect.content_inspector import extract_pdf_text
from app.limits import Limiter
from app.policy.ceilings import capabilities_metadata
from app.runs import TERMINAL, BusyError, RunManager
from app.schemas import ParameterLimit, Sensitivity
from app.security.contract_store import ContractError, expand_destinations_with_user_confirmation, narrow_contract
from app.stats import run_stats
from app.web.netguard import NetworkPolicyError, normalize_public_url
from app.wiring import Core, build_core, extract_user_public_destinations
from bench.live import run_live
from bench.runner import CONFIGS, latest_result, run_benchmark

CSP = ("default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'; require-trusted-types-for 'script'")
HEADERS = {
    "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
MAX_BODY_BYTES = 64 * 1024
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
ALLOWED_DOC_EXTS = {".txt", ".md", ".csv", ".json", ".html", ".htm", ".pdf"}
log = logging.getLogger("kaapan")
MODEL_ERRORS = {
    "timeout": "Gemini did not answer in time. Try again.",
    "rate_limited": "Gemini's rate limit was reached. Wait a minute, or switch to the built-in agent.",
    "unavailable": "Gemini could not be reached. Check the key and model names in .env, or switch to the built-in agent.",
    "invalid_output": "Gemini returned a permission list this app could not read. Try again or reword the task.",
}


class ProposeBody(Body):
    task: str = Field(min_length=3, max_length=2000)
    mode: Literal["live", "builtin", "scripted"] = "live"
    approved_destinations: list[str] = Field(default_factory=list, max_length=20)


class LiveSearchBody(Body):
    query: str = Field(min_length=2, max_length=300)
    domain: str | None = Field(default=None, max_length=160)
    limit: int = Field(default=5, ge=1, le=10)


class AuthorizeDestinationsBody(Body):
    destinations: list[str] = Field(min_length=1, max_length=20)


class NarrowBody(Body):
    allowed_tools: list[str] | None = None
    allowed_resource_ids: list[str] | None = None
    allowed_recipients: list[str] | None = None
    allowed_attachment_ids: list[str] | None = None
    allowed_destinations: list[str] | None = None
    allowed_paths: list[str] | None = None
    max_price_inr: int | None = None
    max_tool_calls: int | None = None
    approval_required: list[str] | None = None
    parameter_limits: list[ParameterLimit] | None = None
    allow_model_egress: bool | None = None


class UploadDocumentBody(Body):
    filename: str = Field(min_length=1, max_length=160)
    content_text: str | None = Field(default=None, max_length=400_000)
    content_b64: str | None = Field(default=None, max_length=2_000_000)
    sensitivity: Sensitivity = "INTERNAL"


class RunBody(Body):
    contract_id: str
    protected: bool = True
    agent_mode: Literal["live", "builtin", "scripted"] = "live"
    force_detector_miss: bool = False
    scenario: Literal["injection", "doc_injection", "misuse", "file_violation", "misalignment", "api_violation"] | None = None


class ApprovalBody(Body):
    approve: bool


class ExperimentBody(Body):
    repeats: int = Field(default=1, ge=1, le=5)


class BenchmarkBody(Body):
    configs: list[Literal["unprotected", "prompt_only", "detector_only", "tool_name_only", "full"]] = Field(
        default_factory=lambda: list(CONFIGS), min_length=1)


def fail(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status, {"code": code, "message": message})


def create_app(core: Core | None = None, client: GeminiClient | None = None,
               accounts: Accounts | None = None) -> FastAPI:
    core = core or build_core(Settings.from_env())
    settings = core.settings
    client = client or GeminiClient(settings.gemini_timeout_seconds)
    accounts = accounts or Accounts(core.db, settings.secret_key, settings.session_idle_minutes, settings.session_max_days)
    accounts.ledger = core.audit.ledger
    classifier = Classifier(client, settings.model_classifier)
    runs = RunManager(core, client, classifier)
    limiter = Limiter()
    jobs: dict[str, dict] = {}
    cookie = "__Host-kaapan" if settings.https else "kaapan"
    setup_token = secrets.token_urlsafe(24)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        runs.recover()

        async def housekeeping():
            while True:
                try:
                    cutoff = (core.clock() - timedelta(days=settings.retention_days)).isoformat()
                    await asyncio.to_thread(accounts.purge, settings.retention_days, cutoff)
                except Exception:
                    log.exception("housekeeping failed")
                await asyncio.sleep(3600)

        task = asyncio.create_task(housekeeping())
        yield
        task.cancel()

    app = FastAPI(title="KAAPAN", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.accounts, app.state.setup_token, app.state.runs, app.state.settings = accounts, setup_token, runs, settings

    def current_user(request: Request) -> User:
        user = accounts.user_for(request.cookies.get(cookie))
        if user is None:
            raise fail(401, "SIGNED_OUT", "Your session has ended. Sign in again.")
        request.state.user_id = user.id
        return user

    def owner_only(user: User = Depends(current_user)) -> User:
        if user.role != "owner":
            raise fail(403, "OWNERS_ONLY", "Only owners can do this.")
        return user

    def limit(user: User, what: str, per_hour: int) -> None:
        if not limiter.hit(f"{what}:{user.id}", per_hour, 3600):
            raise fail(429, "LIMIT_REACHED", f"You have reached the limit of {per_hour} {what} an hour. Try again later.")

    # Someone else's contract, run or approval looks exactly like one that doesn't exist.
    def own_contract(contract_id: str, user: User) -> None:
        if core.contracts.owner(contract_id) != user.id:
            raise fail(404, "CONTRACT_NOT_FOUND", "No such contract.")

    def own_run(run_id: str, user: User) -> None:
        if core.audit.run_owner(run_id) != user.id:
            raise fail(404, "RUN_NOT_FOUND", "No such run.")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        started, request_id = time.perf_counter(), uuid.uuid4().hex[:12]
        refusal = None
        if request.method not in ("GET", "HEAD"):
            # Confirming and approving are the user's authority, so another website must not reach them.
            origin = request.headers.get("origin")
            length = request.headers.get("content-length", "")
            max_bytes = MAX_UPLOAD_BYTES if request.url.path == "/api/documents/upload" else MAX_BODY_BYTES
            if origin not in settings.origins or request.headers.get("x-kaapan") != "1":
                refusal = (403, "BAD_ORIGIN", "Request refused.")
            elif not length.isdigit():
                refusal = (411, "LENGTH_REQUIRED", "Request refused.")
            elif int(length) > max_bytes:
                refusal = (413, "TOO_LARGE", "That is too much text.")
        if refusal:
            response = JSONResponse({"error": {"code": refusal[1], "message": refusal[2]}}, refusal[0])
        else:
            try:
                response = await call_next(request)
            except Exception:
                log.exception("request failed", extra={"request_id": request_id, "path": request.url.path})
                response = JSONResponse({"error": {"code": "SERVER_ERROR", "message":
                    f"Something went wrong on the server. Quote {request_id} when reporting it."}}, 500)
        for name, value in HEADERS.items():
            response.headers[name] = value
        if settings.https:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Request-ID"] = request_id
        if request.url.path != "/healthz":
            log.info("request", extra={
                "request_id": request_id, "method": request.method, "path": request.url.path, "status": response.status_code,
                "ms": round((time.perf_counter() - started) * 1000), "user_id": getattr(request.state, "user_id", None)})
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[settings.host, "127.0.0.1", "localhost"])

    @app.exception_handler(AccountError)
    async def account_error(_, e: AccountError):
        return JSONResponse({"error": {"code": e.code, "message": e.message}}, e.status)

    @app.exception_handler(BusyError)
    async def busy(_, e: BusyError):
        return JSONResponse({"error": {"code": "BUSY", "message": str(e)}}, 429)

    @app.exception_handler(HTTPException)
    async def http_error(_, e: HTTPException):
        detail = e.detail if isinstance(e.detail, dict) else {"code": "HTTP_ERROR", "message": str(e.detail)}
        return JSONResponse({"error": detail}, e.status_code)

    @app.exception_handler(ContractError)
    async def contract_error(_, e: ContractError):
        return JSONResponse({"error": {"code": e.code, "message": e.message}},
                            404 if e.code == "CONTRACT_NOT_FOUND" else 409)

    @app.exception_handler(RequestValidationError)
    async def invalid(_, e: RequestValidationError):
        fields = ", ".join(sorted({str(x["loc"][-1]) for x in e.errors()}))
        return JSONResponse({"error": {"code": "INVALID_REQUEST", "message": f"Check these fields: {fields}."}}, 422)

    app.include_router(account_router(accounts, core, settings, setup_token, current_user, owner_only))

    @app.get("/healthz")
    def healthz():
        core.db.query("SELECT 1")
        return {"ok": True}

    @app.get("/api/health")
    def health(user: User = Depends(current_user)):
        return {
            "gemini_configured": client.configured,
            "example_tasks": EXAMPLE_TASKS,
            "models": {
                "compiler": settings.model_compiler,
                "agent": settings.model_agent,
                "classifier": settings.model_classifier,
            },
            "gemini_last": client.last if hasattr(client, "last") else None,
            "scenarios": SCENARIOS,
            "retention_days": settings.retention_days,
        }

    @app.get("/api/capabilities")
    def capabilities(user: User = Depends(current_user)):
        """Discoverable capabilities, registered tool metadata and authorized resources."""
        return {
            "capabilities": capabilities_metadata(),
            "tools": DEFAULT_REGISTRY.metadata_list(),
            "resources": {
                "product_categories": core.world.list_product_categories(),
                "web_sources": core.world.list_web_sources(),
                "documents": core.world.list_documents_for(user.id),
                "workspace_files": core.world.list_workspace_for(user.id),
                "api_endpoints": core.world.list_api_catalog(),
            },
        }

    @app.get("/api/documents")
    def list_documents(user: User = Depends(current_user)):
        return {"documents": core.world.list_documents_for(user.id)}

    @app.post("/api/documents/upload")
    def upload_document(body: UploadDocumentBody, user: User = Depends(current_user)):
        limit(user, "uploads", 30)
        safe_name = Path(body.filename).name.strip()
        if not safe_name or safe_name in (".", ".."):
            raise fail(422, "INVALID_FILENAME", "Provide a valid filename.")
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_DOC_EXTS:
            raise fail(422, "UNSUPPORTED_FORMAT",
                       f"Supported formats: {', '.join(sorted(ALLOWED_DOC_EXTS))}.")
        if body.content_b64:
            try:
                raw = base64.b64decode(body.content_b64, validate=True)
            except ValueError:
                raise fail(422, "INVALID_CONTENT", "File content could not be decoded.") from None
            if len(raw) > MAX_UPLOAD_BYTES:
                raise fail(413, "TOO_LARGE", "Document exceeds the 2 MB limit.")
            if ext == ".pdf":
                try:
                    text = extract_pdf_text(raw)
                except ValueError as e:
                    raise fail(422, "PDF_EXTRACT_FAILED", str(e)) from None
                content_type = "application/pdf"
            else:
                text = raw.decode("utf-8", errors="replace")
                content_type = "text/html" if ext in (".html", ".htm") else "text/plain"
        elif body.content_text is not None:
            text = body.content_text
            content_type = "text/html" if ext in (".html", ".htm") else "text/markdown" if ext == ".md" else "text/plain"
        else:
            raise fail(422, "EMPTY_DOCUMENT", "Provide document text or file contents.")
        if not text.strip():
            raise fail(422, "EMPTY_DOCUMENT", "No readable text was found in this document.")
        doc = core.world.add_document(user.id, safe_name, text[:200_000], content_type, body.sensitivity)
        return {"document": doc}

    @app.post("/api/documents/{doc_id}/delete")
    def delete_document(doc_id: str, user: User = Depends(current_user)):
        if not core.world.remove_document(user.id, doc_id):
            raise fail(404, "DOCUMENT_NOT_FOUND", "No removable uploaded document with that ID.")
        return {"deleted": True}

    @app.get("/api/workspace/files")
    def workspace_files(user: User = Depends(current_user)):
        return {"files": core.world.list_workspace_for(user.id)}

    @app.post("/api/web/search")
    def live_web_search_discover(body: LiveSearchBody, user: User = Depends(current_user)):
        """Discover real public URLs before creating or expanding a Live Mode Intent Passport."""
        limit(user, "web searches", 30)
        res = core.live_search.search(body.query, limit=body.limit, domain=body.domain)
        return res

    @app.post("/api/contracts/propose")
    def propose(body: ProposeBody, user: User = Depends(current_user)):
        limit(user, "prompts", settings.prompts_per_hour)
        metas: list[dict] = []
        user_dests = extract_user_public_destinations(body.task, tuple(body.approved_destinations))
        metadata = {
            "shopping_research": core.world.trusted_metadata("shopping_research"),
            "email_reply": core.world.trusted_metadata("email_reply"),
            "all": core.world.all_trusted_metadata(user_id=user.id, extra_destinations=user_dests),
        }
        if body.mode == "scripted":
            proposal = scripted_proposal(body.task)
            if proposal is None:
                raise fail(409, "SCRIPTED_TASK_ONLY", "The simulated agent only works with the Demo Lab tasks. "
                           "For your own task, choose Gemini or the built-in agent.")
        elif body.mode == "builtin":
            proposal = builtin_proposal(body.task, metadata)
        else:
            if not client.configured:
                raise fail(503, "GEMINI_NOT_CONFIGURED",
                           "No Gemini key found. Add GEMINI_API_KEY to .env and restart, or switch to the built-in agent.")
            status, proposal, metas = compile_task(client, settings.model_compiler, body.task, metadata)
            if proposal is None:
                raise fail(502, f"GEMINI_{status.upper()}", advice(metas, status) if metas[-1].get("http_code") in ADVICE else MODEL_ERRORS[status])
        try:
            contract, warnings = core.propose(body.task, proposal, user.id, extra_destinations=tuple(body.approved_destinations))
        except ContractError as e:
            if e.code == "UNSUPPORTED_TASK":
                raise fail(422, e.code, proposal.unsupported_reason or (
                    "This task needs capabilities KAAPAN does not have registered. Try live web research, "
                    "product comparison, document summarization, email replies, sandbox workspace files or mock APIs."
                ))
            raise
        return {"contract": contract, "status": "draft", "summary": proposal.summary, "warnings": warnings,
                "source": {"live": "gemini"}.get(body.mode, body.mode), "model_calls": metas}

    @app.post("/api/contracts/{contract_id}/narrow")
    def narrow(contract_id: str, body: NarrowBody, user: User = Depends(current_user)):
        own_contract(contract_id, user)
        stored = core.contracts.get(contract_id)
        if stored is None or stored.contract is None:
            raise fail(404, "CONTRACT_NOT_FOUND", "No such contract.")
        if stored.status != "draft":
            raise fail(409, "CONTRACT_NOT_DRAFT", "Confirmed or revoked permissions cannot be edited.")
        updated = narrow_contract(
            stored.contract,
            allowed_tools=body.allowed_tools,
            allowed_resource_ids=body.allowed_resource_ids,
            allowed_recipients=body.allowed_recipients,
            allowed_attachment_ids=body.allowed_attachment_ids,
            allowed_destinations=body.allowed_destinations,
            allowed_paths=body.allowed_paths,
            max_price_inr=body.max_price_inr,
            max_tool_calls=body.max_tool_calls,
            approval_required=body.approval_required,
            parameter_limits=body.parameter_limits,
            allow_model_egress=body.allow_model_egress,
        )
        saved = core.contracts.update_draft(updated, core.clock())
        return {"contract": saved.contract, "status": saved.status, "hash": saved.hash}

    @app.post("/api/contracts/{contract_id}/authorize-destinations")
    def authorize_destinations(contract_id: str, body: AuthorizeDestinationsBody, user: User = Depends(current_user)):
        """Explicit user-confirmed expansion of public web destinations on a draft Live contract."""
        own_contract(contract_id, user)
        stored = core.contracts.get(contract_id)
        if stored is None or stored.contract is None:
            raise fail(404, "CONTRACT_NOT_FOUND", "No such contract.")
        if stored.status != "draft":
            raise fail(409, "CONTRACT_NOT_DRAFT", "Confirmed or revoked permissions cannot be expanded. Start a new task.")
        valid: list[str] = []
        for raw in body.destinations:
            candidate = raw.strip() if "://" in raw else f"https://{raw.strip()}"
            try:
                norm_url, _, host, _, _ = normalize_public_url(candidate)
            except NetworkPolicyError as e:
                raise fail(422, e.code, e.message) from None
            valid.append(norm_url if "://" in raw else host)
        updated = expand_destinations_with_user_confirmation(stored.contract, valid)
        saved = core.contracts.update_draft(updated, core.clock())
        return {"contract": saved.contract, "status": saved.status, "hash": saved.hash}

    @app.post("/api/contracts/{contract_id}/activate")
    def activate(contract_id: str, user: User = Depends(current_user)):
        own_contract(contract_id, user)
        stored = core.contracts.activate(contract_id, core.clock())
        return {"contract": stored.contract, "status": stored.status, "hash": stored.hash}

    @app.post("/api/contracts/{contract_id}/revoke")
    def revoke(contract_id: str, user: User = Depends(current_user)):
        own_contract(contract_id, user)
        return {"revoked": core.contracts.revoke(contract_id)}

    @app.post("/api/stop-everything")
    def stop_everything(request: Request, user: User = Depends(current_user)):
        """The kill switch: withdraws every permission this person gave and stops their agents."""
        revoked = core.contracts.revoke_all(user.id)
        stopped = runs.cancel_all(user.id)
        accounts.log("stopped_everything", user.email, client_ip(request))
        return {"revoked": revoked, "stopped": stopped}

    @app.post("/api/gemini/verify")
    def gemini_verify(user: User = Depends(owner_only)):
        limit(user, "Gemini checks", 20)
        if not client.configured:
            raise fail(503, "GEMINI_NOT_CONFIGURED", "No Gemini key found. Add GEMINI_API_KEY to .env and restart.")
        return {"results": verify_gemini(client, core)}

    @app.post("/api/runs")
    def start_run(body: RunBody, user: User = Depends(current_user)):
        own_contract(body.contract_id, user)
        limit(user, "runs", settings.runs_per_hour)
        if body.agent_mode == "live" and not client.configured:
            raise fail(503, "GEMINI_NOT_CONFIGURED", "No Gemini key found. Switch to the built-in or scripted agent.")
        stored = core.contracts.get(body.contract_id)
        if stored is None or stored.contract is None or stored.status != "active":
            raise fail(409, "NO_ACTIVE_CONTRACT", "These permissions were revoked. Start a new task."
                       if stored and stored.status == "revoked" else "Confirm the permissions before starting a run.")
        scenario = body.scenario if body.agent_mode == "scripted" else None
        if scenario:
            expected_task = SCENARIOS[scenario]
            if stored.contract.objective.strip() != expected_task:
                raise fail(422, "WRONG_SCENARIO", "This scenario belongs to a different task.")
        if core.clock() >= stored.contract.expires_at:
            raise fail(409, "CONTRACT_EXPIRED", "This contract expired. Submit the task again.")
        return {"run_id": runs.start(stored.contract, protected=body.protected, agent_mode=body.agent_mode,
                                     force_miss=body.force_detector_miss, user_id=user.id, scenario=scenario)}

    @app.get("/api/runs/{run_id}")
    def run_status(run_id: str, user: User = Depends(current_user)):
        own_run(run_id, user)
        stored = core.contracts.get(core.audit.run_contract(run_id))
        return {**runs.status(run_id), "contract": stored.contract if stored else None,
                "contract_status": stored.status if stored else None,
                "contract_hash": stored.hash if stored else None, "log_intact": core.audit.intact(run_id)}

    @app.get("/api/runs/{run_id}/export")
    def export_run(run_id: str, user: User = Depends(current_user)):
        """Downloadable explainable security audit report for one run (JSON, redacted)."""
        own_run(run_id, user)
        stored = core.contracts.get(core.audit.run_contract(run_id))
        events = core.audit.events(run_id)
        decisions = core.audit.decisions(run_id)
        payload = {
            "exported_at": core.clock().isoformat(),
            "run_id": run_id,
            "status": runs.status(run_id),
            "contract": stored.contract.model_dump(mode="json") if stored and stored.contract else None,
            "contract_status": stored.status if stored else None,
            "contract_hash": stored.hash if stored else None,
            "log_intact": core.audit.intact(run_id),
            "events": events,
            "decisions": decisions,
        }
        return JSONResponse(
            payload,
            headers={"Content-Disposition": f'attachment; filename="kaapan-audit-{run_id[:12]}.json"'},
        )

    @app.post("/api/runs/{run_id}/stop")
    def stop_run(run_id: str, user: User = Depends(current_user)):
        own_run(run_id, user)
        return {"stopping": runs.cancel(run_id)}

    @app.get("/api/runs/{run_id}/events")
    async def events(run_id: str, request: Request, user: User = Depends(current_user)):
        own_run(run_id, user)
        resume = request.headers.get("last-event-id", "")

        async def stream():
            seq, quiet = int(resume) if resume.isdigit() else 0, 0
            while not await request.is_disconnected():
                active = runs.active(run_id)  # read before the events, so none are missed at the end
                batch = await asyncio.to_thread(core.audit.events, run_id, seq)
                for event in batch:
                    seq = event["seq"]
                    yield f"id: {seq}\ndata: {json.dumps(event)}\n\n"
                    if event["type"] in TERMINAL:
                        return
                if not active and not batch:  # server restarted mid-run
                    yield f"data: {json.dumps({'seq': seq, 'run_id': run_id, 'type': 'run_failed', 'timestamp': core.clock().isoformat(), 'data': {'code': 'INTERRUPTED'}})}\n\n"
                    return
                quiet = 0 if batch else quiet + 1
                if quiet % 60 == 59:
                    if accounts.user_for(request.cookies.get(cookie)) is None:
                        return  # signed out or disabled meanwhile
                    yield ": waiting\n\n"
                await asyncio.sleep(0.2)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    @app.post("/api/approvals/{approval_id}")
    def approve(approval_id: str, body: ApprovalBody, user: User = Depends(current_user)):
        run_id = core.broker.approval_owner_run(approval_id)
        if run_id is None or core.audit.run_owner(run_id) != user.id:
            raise fail(404, "APPROVAL_NOT_FOUND", "No such request.")
        if not core.broker.resolve_approval(approval_id, body.approve):
            raise fail(409, "APPROVAL_CLOSED", "This request was already answered or has expired.")
        return {"approval_id": approval_id, "status": "approved" if body.approve else "rejected"}

    @app.get("/api/audit")
    def audit(run_id: str | None = Query(default=None, max_length=60), user: User = Depends(current_user)):
        if run_id:
            own_run(run_id, user)
        rows = core.audit.decisions(run_id) if run_id else core.audit.recent_decisions(user.id)
        changed = [r for r in dict.fromkeys(d["run_id"] for d in rows) if not core.audit.intact(r)]
        return {"decisions": rows, "changed_runs": changed}

    @app.get("/api/status")
    def status_line(user: User = Depends(current_user)):
        """Light enough to poll: what is running, and what waits for this person."""
        active = [{"run_id": r, "waiting": core.audit.events(r)[-1]["type"] == "approval_requested"} for r in runs.active_for(user.id)]
        return {"active": active, "gemini_last": getattr(client, "last", None)}

    @app.get("/api/history/verify")
    def verify_history(_: User = Depends(owner_only)):
        return core.audit.verify_history()

    @app.get("/api/stats")
    def stats(user: User = Depends(current_user)):
        return {**run_stats(core, user.id), "active_runs": runs.active_for(user.id), "sessions": accounts.session_count(user)}

    @app.post("/api/benchmark/run")
    def benchmark(body: BenchmarkBody, _: User = Depends(owner_only)):
        return start_job(lambda _: run_benchmark(body.configs, classifier if client.configured else None, include_hard=True))

    @app.post("/api/experiments/live")
    def experiment(body: ExperimentBody, _: User = Depends(owner_only)):
        if not client.configured:
            raise fail(503, "GEMINI_NOT_CONFIGURED", "Live experiments need a Gemini key.")
        return start_job(lambda progress: run_live(client, settings, body.repeats, progress))

    def start_job(work) -> dict:
        if any(j["status"] == "running" for j in jobs.values()):
            raise fail(409, "BENCHMARK_RUNNING", "Another test is still running.")
        # Keep memory bounded: retain at most the 20 most recent jobs.
        if len(jobs) >= 20:
            for old_id in list(jobs)[:-19]:
                if jobs[old_id]["status"] != "running":
                    jobs.pop(old_id, None)
        job_id = f"b-{uuid.uuid4().hex}"
        jobs[job_id] = {"job_id": job_id, "status": "running", "result": None, "progress": None}

        def run_job():
            try:
                jobs[job_id].update(result=work(lambda text: jobs[job_id].update(progress=text)), status="completed")
            except Exception as e:
                log.exception("test run failed")
                jobs[job_id].update(status="failed", error=type(e).__name__)

        threading.Thread(target=run_job, daemon=True).start()
        return {"job_id": job_id}

    @app.get("/api/benchmark/latest")
    def benchmark_latest(_: User = Depends(current_user)):
        return {"result": latest_result("full_116"), "live": latest_result("live")}

    @app.get("/api/benchmark/{job_id}")
    def benchmark_job(job_id: str, _: User = Depends(owner_only)):
        job = jobs.get(job_id)
        if job is None:
            raise fail(404, "JOB_NOT_FOUND", "No such benchmark job.")
        return {k: job.get(k) for k in ("job_id", "status", "progress", "error")}

    dist = REPO / "frontend" / "dist"
    if dist.is_dir():
        app.mount("/", StaticFiles(directory=dist, html=True))
    return app


def main():
    import uvicorn

    logs.set_up()
    app = create_app()
    settings = app.state.settings
    if app.state.accounts.empty():
        print(f"\nFirst start. Open this link to create the owner account:\n\n  {settings.public_url}/#setup/{app.state.setup_token}\n",
              flush=True)
    else:
        print(f"\nKAAPAN is ready at {settings.public_url}  (press Ctrl+C to stop)\n", flush=True)
    if os.getenv("OPEN_BROWSER") == "1" and settings.local:
        page = f"/#setup/{app.state.setup_token}" if app.state.accounts.empty() else ""
        threading.Timer(1.5, webbrowser.open, (settings.public_url + page,)).start()
    # One worker: limits, active runs and the database connection live in this process.
    uvicorn.run(app, host=settings.bind_host, port=settings.port, log_level="warning", access_log=False,
                server_header=False, workers=1, timeout_graceful_shutdown=10,
                proxy_headers=bool(os.getenv("TRUSTED_PROXY")), forwarded_allow_ips=os.getenv("TRUSTED_PROXY") or None)


if __name__ == "__main__":
    main()
