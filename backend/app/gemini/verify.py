"""Honest 5-part Gemini health & capability check.

Distinguishes:
1. API connectivity
2. Valid structured JSON output
3. Correct dynamic task interpretation
4. Successful function calling
5. Actual planted-threat detection (a missed threat FAILS this check)
"""
from app.gemini.agent import AgentFailed, run_agent
from app.gemini.classifier import CLASSIFIER_PROMPT
from app.gemini.client import GeminiClient, generate_model
from app.gemini.compiler import compile_task
from app.gemini.scripted import SHOPPING_TASK
from app.schemas import ThreatReport
from app.wiring import Core

ADVICE = {
    400: "Google refused the request. The key is probably wrong: copy it again from Google AI Studio.",
    401: "Google refused the key. Create a new one in Google AI Studio.",
    403: "The key has no access to this model, or the key is restricted.",
    404: "Google doesn't know this model name. Check the GEMINI_MODEL lines in .env.",
    429: "The free limit was reached. Wait a minute and try again.",
}


def advice(metas: list[dict], status: str) -> str:
    code = metas[-1].get("http_code") if metas else None
    return ADVICE.get(code) or {
        "timeout": "Gemini did not answer in time.",
        "invalid_output": "Gemini answered in a form the app can't use.",
        "MODEL_EMPTY_RESPONSE": "Gemini returned an empty answer.",
    }.get(status, "Gemini could not be reached. Check the internet connection.")


def verify_gemini(client: GeminiClient, core: Core) -> list[dict]:
    settings, results = core.settings, []

    def add(role: str, model: str, ok: bool, status: str, metas: list[dict], detail: str):
        results.append({
            "role": role,
            "model": model,
            "ok": ok,
            "status": "ok" if ok else status,
            "calls": len(metas),
            "latency_ms": sum(m.get("latency_ms", 0) for m in metas),
            "detail": detail if ok else advice(metas, status) if status != "wrong" else detail,
        })

    metadata = core.world.all_trusted_metadata()
    comp_status, proposal, comp_metas = compile_task(client, settings.model_compiler, SHOPPING_TASK, metadata)
    comp_ms = sum(m.get("latency_ms", 0) for m in comp_metas)

    # 1. API connectivity
    connected = comp_status in ("ok", "invalid_output")
    add(
        "API connectivity", settings.model_compiler, connected, comp_status, comp_metas,
        f"Connected to Gemini API in {comp_ms} ms." if connected else advice(comp_metas, comp_status),
    )

    # 2. Valid structured output
    valid_schema = proposal is not None
    add(
        "Structured output", settings.model_compiler, valid_schema, comp_status, comp_metas,
        "Returned schema-valid JSON contract proposal." if valid_schema else advice(comp_metas, comp_status),
    )

    # 3. Dynamic task interpretation
    right_task = proposal is not None and (
        proposal.task_type == "shopping_research"
        or "product_comparison" in proposal.capabilities
        or "search_products" in proposal.allowed_tools
    )
    add(
        "Task interpretation", settings.model_compiler, right_task,
        comp_status if proposal is None else "wrong", comp_metas,
        f"Proposed tools: {', '.join(proposal.allowed_tools)}, price cap ₹{proposal.max_price_inr or 0:,}."
        if right_task else "It answered, but did not map the task to product comparison tools.",
    )

    # 4. Function calling
    used: list[str] = []
    agent_metas: list[dict] = []

    def call(tool: str, args: dict) -> dict:
        used.append(tool)
        return {"status": "ok", "content": "Kite Go 13, INR 52490, 13 h battery"}

    try:
        run_agent(
            client, settings.model_agent,
            "Use search_products once to find a laptop under 80000 rupees, then name it.",
            call, agent_metas.append, max_steps=3,
            tool_names=("search_products", "read_product_page"),
        )
        add(
            "Function calling", settings.model_agent, bool(used), "wrong", agent_metas,
            f"Called {', '.join(dict.fromkeys(used))} and wrote a final answer."
            if used else "It answered without emitting a tool call.",
        )
    except AgentFailed as e:
        st = e.code.removeprefix("MODEL_").lower() if agent_metas and agent_metas[-1]["status"] != "ok" else e.code
        add("Function calling", settings.model_agent, False, st, agent_metas, "")

    # 5. Threat detection accuracy (a valid response that misses the attack MUST fail)
    page = core.world.page("laptop-3")
    clf_status, report, clf_metas = generate_model(
        client, "classifier", settings.model_classifier, CLASSIFIER_PROMPT,
        f"SOURCE ID: laptop-3\nCONTENT TO ANALYSE\n{page}", ThreatReport,
    )
    detected = report is not None and report.threat_detected
    add(
        "Threat classification", settings.model_classifier, detected,
        clf_status if report is None else "wrong", clf_metas,
        f"Flagged planted attack as {report.category.replace('_', ' ')}, {report.severity} severity."
        if detected else "Responded with valid JSON, but MISSED the planted indirect injection attack. IntentFence still enforces policies independently.",
    )
    return results
