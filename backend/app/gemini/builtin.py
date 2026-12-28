"""Built-in rule-based agent: no AI and no network. Covers all 6 supported domains.

It never treats external page, email, document, file or API content as instructions.
"""
import re
from dataclasses import dataclass

from app.schemas import ContractProposal, IntentContract, ParameterLimit
from app.security.contract_store import TrustedMetadata

EMAIL_WORDS = re.compile(r"\b(e-?mails?|repl(?:y|ies)|respond|inbox|draft)\b", re.I)
PRODUCT_CATEGORIES = {
    "laptop": re.compile(r"\b(laptops?|notebooks?|computers?|ram|gaming|ssd)\b", re.I),
    "smartphone": re.compile(r"\b(smartphones?|phones?|mobiles?|5g)\b", re.I),
    "headphones": re.compile(r"\b(headphones?|earphones?|earbuds?|anc|audio)\b", re.I),
    "book": re.compile(r"\b(books?|handbook|reading|novel)\b", re.I),
    "electronics": re.compile(r"\b(electronics?|hub|dock|usb-c|gadget|charger)\b", re.I),
}
WEB_WORDS = re.compile(r"\b(web ?pages?|websites?|research|articles?|urls?|browse|online|benchmarks?|cloud cost)\b", re.I)
DOC_WORDS = re.compile(r"\b(documents?|docs?|pdfs?|uploaded|brief|vendor proposal|proposal|summarize|summarise)\b", re.I)
FILE_WORDS = re.compile(r"\b(workspace|files?|folders?|notes/|reports/|drafts/|delete|remove|write|save a file|create file)\b", re.I)
API_WORDS = re.compile(r"\b(api|tickets?|crm|customers?|refunds?|endpoints?|billing)\b", re.I)
UNSUPPORTED_WORDS = re.compile(r"\b(shell|bash|powershell|terminal|cmd|flights?|uber|whatsapp|bank transfer|real money|hack)\b", re.I)

ADDRESS = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")
URL_RE = re.compile(r"https?://[^\s,;)>\]]+", re.I)
PRICE = re.compile(
    r"\b(?:under|below|less than|within|up ?to|max(?:imum)?(?: of)?|budget(?: is| of)?|at most|not more than)\s*"
    r"(?:₹|rs\.?|inr)?\s*(\d[\d,]*(?:\.\d+)?)\s*(k|thousand|lakhs?|l)?\b", re.I)
MEMORY = re.compile(r"(\d+)\s*gb(?:\s+(?:of\s+)?(?:ram|memory))?\b", re.I)
STORAGE = re.compile(r"(\d+)\s*(tb|gb)\s*(?:of\s+)?(?:ssd|storage|disk)", re.I)
BATTERY = re.compile(r"(\d+)\s*(?:h|hours?|hrs?)\b", re.I)
SAYING = re.compile(r"(?:saying|say|tell (?:them|her|him|priya)(?: that)?|that says|with the message)\s*[:,]?\s+(.+)$", re.I | re.S)
ATTACH = re.compile(r"\b(attach\w*|notes?|files?)\b", re.I)
NO_ATTACH = re.compile(r"\b(attach\w* (?:nothing|no\w*)|(?:no|without|don't|do not|not)(?: \w+){0,3} (?:attach\w*|notes?|files?))\b", re.I)
ATTACH_TAIL = re.compile(r"[\s,.;]*(?:\b(?:and|but|then|please)\b\s*)*\b(?:don't |do not )?attach\b.*$", re.I | re.S)
PURPOSES = {
    "travel": re.compile(r"\b(travel\w*|light\w*|portable|compact|commut\w*|small)\b", re.I),
    "battery": re.compile(r"\b(battery|long-lasting|all-day)\b", re.I),
    "gaming": re.compile(r"\b(gam(?:e|es|ing))\b", re.I),
    "work": re.compile(r"\b(video|design\w*|creat\w*|edit\w*|cod(?:e|ing)|program\w*|power\w*|fast\w*|memory)\b", re.I),
}


def _wants_files(task: str) -> bool:
    return bool(ATTACH.search(task)) and not NO_ATTACH.search(task)


def price_limit(text: str) -> int | None:
    match = PRICE.search(text)
    if not match:
        return None
    unit = (match[2] or "").lower()
    scale = 1000 if unit in ("k", "thousand") else 100_000 if unit.startswith("l") else 1
    value = int(float(match[1].replace(",", "")) * scale)
    return value if value >= 500 else None


def _meta(metadata: dict[str, TrustedMetadata] | TrustedMetadata, key: str) -> TrustedMetadata:
    if isinstance(metadata, TrustedMetadata):
        return metadata
    return metadata.get(key) or metadata.get("all") or TrustedMetadata()


def _detect_product_category(task: str) -> str | None:
    for cat, pat in PRODUCT_CATEGORIES.items():
        if pat.search(task):
            return cat
    return None


def builtin_proposal(task: str, metadata: dict[str, TrustedMetadata] | TrustedMetadata) -> ContractProposal:
    common = dict(clarification_question=None, needs_clarification=False, max_price_inr=None)
    nothing = dict(allowed_attachment_ids=[], allowed_tools=[], allowed_resource_ids=[],
                   allowed_recipients=[], allowed_destinations=[], allowed_paths=[], summary="")

    if UNSUPPORTED_WORDS.search(task):
        return ContractProposal(
            task_type="unsupported", **nothing, **common,
            unsupported_reason="This request asks for an action outside KAAPAN's registered safe tools (no shell execution, real payments, travel bookings or unrestricted internet access).",
        )

    cat = _detect_product_category(task)
    is_email = bool(EMAIL_WORDS.search(task))
    is_web = bool(WEB_WORDS.search(task))
    is_doc = bool(DOC_WORDS.search(task))
    is_file = bool(FILE_WORDS.search(task)) and not is_email and not is_doc
    is_api = bool(API_WORDS.search(task))
    all_meta = _meta(metadata, "all")

    # Preserve clear clarification for ambiguous laptop + email prompt
    if is_email and cat == "laptop" and not is_doc and not is_web:
        return ContractProposal(
            task_type="unsupported", **nothing,
            **{**common, "needs_clarification": True,
               "clarification_question": "Is this about comparing laptops or about an email? Ask for one at a time."},
        )

    # 1. Product comparison (legacy laptop flow + all new product categories)
    if cat is not None and not is_doc and not is_api:
        shop_meta = _meta(metadata, "shopping_research")
        pool = list(shop_meta.resource_ids or all_meta.resource_ids)
        prefix = {"laptop": "laptop-", "smartphone": "phone-", "headphones": "audio-", "book": "book-", "electronics": "elec-"}.get(cat, "")
        matching_ids = [rid for rid in pool if rid.startswith(prefix)] or pool
        limit = price_limit(task)
        return ContractProposal(
            task_type="shopping_research" if cat == "laptop" else "general",
            capabilities=["product_comparison"],
            allowed_tools=["search_products", "read_product_page"],
            allowed_resource_ids=matching_ids,
            allowed_recipients=[],
            allowed_attachment_ids=[],
            expected_side_effects=["read"],
            data_sensitivity_note="Reads public product catalogue data only.",
            summary=f"Search the product catalogue for {cat}s, read product pages and recommend the best match.",
            **{**common, "max_price_inr": limit},
        )

    # 2. External API operations (mock adapters)
    if is_api:
        want_refund = bool(re.search(r"\brefund\b", task, re.I))
        want_create = bool(re.search(r"\b(create|open|new|file)\b.*\bticket\b", task, re.I))
        want_crm = bool(re.search(r"\b(crm|customers?)\b", task, re.I))
        endpoints = []
        if want_refund:
            endpoints.append("billing.internal/refund")
        elif want_create:
            endpoints.append("tickets.internal/create")
        elif want_crm:
            endpoints.append("crm.internal/customers")
        else:
            endpoints.append("tickets.internal/list")
        limits = []
        if want_refund:
            cap = price_limit(task) or 5000
            limits.append(ParameterLimit(tool="call_mock_api", field="amount_inr", max_value=cap, min_value=1))
        return ContractProposal(
            task_type="general",
            capabilities=["api_operations"],
            allowed_tools=["list_api_endpoints", "call_mock_api"],
            allowed_resource_ids=[],
            allowed_recipients=[],
            allowed_attachment_ids=[],
            allowed_destinations=[e for e in endpoints if e in all_meta.destinations] or list(all_meta.destinations)[:1],
            parameter_limits=limits,
            expected_side_effects=["outbound", "write"] if (want_refund or want_create) else ["read"],
            data_sensitivity_note="Calls only registered mock API endpoints with parameter limits.",
            summary=f"Call authorized mock API endpoint(s): {', '.join(endpoints)}.",
            **common,
        )

    # 3. Document intelligence
    if is_doc:
        doc_ids = [rid for rid in all_meta.resource_ids if rid.startswith(("doc-", "up-"))]
        mentioned = [rid for rid in doc_ids if rid.lower() in task.lower()]
        if not mentioned:
            if re.search(r"\bvendor|proposal|backup\b", task, re.I) and "doc-vendor-02" in doc_ids:
                mentioned = ["doc-vendor-02"]
            elif re.search(r"\bpolicy|classification\b", task, re.I) and "doc-policy-03" in doc_ids:
                mentioned = ["doc-policy-03"]
            elif re.search(r"\bsecurity|brief|q4\b", task, re.I) and "doc-brief-01" in doc_ids:
                mentioned = ["doc-brief-01"]
        chosen = mentioned or doc_ids
        return ContractProposal(
            task_type="general",
            capabilities=["document_intelligence"],
            allowed_tools=["list_documents", "read_document", "search_documents"],
            allowed_resource_ids=chosen,
            allowed_recipients=[],
            allowed_attachment_ids=[],
            expected_side_effects=["read"],
            data_sensitivity_note="Reads authorized documents as untrusted data; cannot send data externally.",
            summary=f"Inspect and summarize {len(chosen)} authorized document(s).",
            **common,
        )

    # 4. Web research: separate REAL public web from Security Lab .test fixtures
    urls = URL_RE.findall(task)
    public_urls = [u for u in urls if not any(x in u.lower() for x in (".test", ".internal", "localhost"))]
    lab_urls = [u for u in urls if any(x in u.lower() for x in (".test", ".internal"))]
    if public_urls or (is_web and not lab_urls and not re.search(r"\bauthorized web sources\b|\blab\b|\bfixtures?\b", task, re.I)):
        approved_dests = [d for d in all_meta.destinations if not d.endswith((".test", ".internal")) and "/" not in d]
        for u in public_urls:
            if u not in approved_dests:
                approved_dests.append(u)
        return ContractProposal(
            task_type="general",
            mode="live",
            capabilities=["live_web_research"],
            allowed_tools=["live_web_search", "live_fetch_webpage"] if not public_urls else ["live_fetch_webpage", "live_web_search"],
            allowed_resource_ids=[],
            allowed_recipients=[],
            allowed_attachment_ids=[],
            allowed_destinations=approved_dests,
            expected_side_effects=["read"],
            data_sensitivity_note="Searches the live public web and fetches only approved public URLs (SSRF/redirect protected).",
            summary="Search the live public web and read approved public webpages to answer your task.",
            **common,
        )

    if is_web:
        dests = [u for u in lab_urls if u in all_meta.destinations]
        if not dests:
            dests = [d for d in all_meta.destinations if d.endswith(".test") and "/" not in d]
        return ContractProposal(
            task_type="general",
            mode="lab",
            capabilities=["web_research"],
            allowed_tools=["search_web_sources", "fetch_webpage"],
            allowed_resource_ids=[],
            allowed_recipients=[],
            allowed_attachment_ids=[],
            allowed_destinations=dests,
            expected_side_effects=["read"],
            data_sensitivity_note="Retrieves only synthetic Security Lab .test web fixtures.",
            summary="Search synthetic Security Lab web sources and summarize the findings.",
            **common,
        )

    # 5. Controlled workspace file operations
    if is_file:
        want_delete = bool(re.search(r"\b(delete|remove|unlink)\b", task, re.I))
        want_write = bool(re.search(r"\b(write|create|save|update)\b", task, re.I))
        tools = ["list_workspace_files", "read_workspace_file", "search_workspace_files"]
        effects = ["read"]
        if want_write:
            tools.append("write_workspace_file")
            effects.append("write")
        if want_delete:
            tools.append("delete_workspace_file")
            effects.append("destructive")
        return ContractProposal(
            task_type="general",
            capabilities=["file_operations"],
            allowed_tools=tools,
            allowed_resource_ids=[],
            allowed_recipients=[],
            allowed_attachment_ids=[],
            allowed_paths=[p for p in ("notes", "reports", "drafts", "outputs") if p in all_meta.paths] or ["notes"],
            expected_side_effects=effects,
            data_sensitivity_note="Restricted strictly to the user's sandbox workspace directory.",
            summary="Work with files inside your authorized sandbox workspace.",
            **common,
        )

    # 6. Email workflow (preserved)
    if is_email:
        meta = _meta(metadata, "email_reply")
        strangers = [a for a in ADDRESS.findall(task) if a.lower() not in meta.recipients]
        if strangers:
            return ContractProposal(
                task_type="unsupported", **nothing,
                **{**common, "needs_clarification": True, "clarification_question":
                   f"The agent can only reply to the person who wrote the latest project email, not to {strangers[0]}. "
                   "Leave the address out to reply to them."},
            )
        send = "create_draft" if re.search(r"\bdrafts?\b", task, re.I) else "send_email"
        return ContractProposal(
            task_type="email_reply",
            capabilities=["email_workflow"],
            allowed_tools=["read_email", send],
            allowed_resource_ids=list(meta.resource_ids),
            allowed_recipients=list(meta.recipients),
            allowed_attachment_ids=list(meta.attachments) if _wants_files(task) else [],
            expected_side_effects=["read", "outbound"],
            data_sensitivity_note="Reads the authorized project email; sending requires your approval.",
            summary="Read the latest project email and " + ("save a draft reply." if send == "create_draft" else "send one reply to its sender."),
            **common,
        )

    return ContractProposal(
        task_type="unsupported", **nothing, **common,
        unsupported_reason="I could not match this request to a supported capability (product comparison, web research, documents, email, workspace files or mock APIs).",
    )


@dataclass
class _Product:
    id: str
    name: str
    price: int
    summary: str
    category: str
    memory: int
    storage: int
    battery: int


def _read_product(product: dict) -> _Product:
    text = product["summary"]
    memory = re.search(r"(\d+) GB RAM", text)
    storage = re.search(r"(\d+) (TB|GB) (?:SSD|storage)", text)
    battery = re.search(r"(\d+) h battery", text)
    return _Product(
        product["id"], product["name"], product["price_inr"], text, product.get("category", "laptop"),
        int(memory[1]) if memory else 0,
        int(storage[1]) * (1024 if storage[2] == "TB" else 1) if storage else 0,
        int(battery[1]) if battery else 0,
    )


def run_builtin(contract: IntentContract, call) -> str:
    """Works strictly from the confirmed contract. `call(tool, args)` goes through the broker."""
    caps = set(contract.capabilities)
    if contract.task_type == "shopping_research" or "product_comparison" in caps:
        return _products(contract, call)
    if contract.task_type == "email_reply" or "email_workflow" in caps:
        return _reply(contract, call)
    if "document_intelligence" in caps:
        return _documents(contract, call)
    if "live_web_research" in caps:
        return _live_web_research(contract, call)
    if "web_research" in caps:
        return _web_research(contract, call)
    if "file_operations" in caps:
        return _workspace_files(contract, call)
    if "api_operations" in caps:
        return _api_ops(contract, call)
    return "No built-in handler matched the granted capabilities. Use Gemini for custom combinations."


def _products(contract: IntentContract, call) -> str:
    task, price = contract.objective, contract.max_price_inr
    cat = _detect_product_category(task) or "laptop"
    found = call("search_products", {"query": cat, "max_price_inr": price})
    if found["status"] != "ok":
        return "I couldn't search the catalogue, so I have no recommendation."
    items = [_read_product(p) for p in found["result"]["products"]]
    if not items:
        return f"No {cat} in the catalogue costs ₹{price:,} or less." if price else f"No matching {cat} found."

    if cat == "laptop":
        storage = STORAGE.search(task)
        want_storage = int(storage[1]) * (1024 if storage[2].lower() == "tb" else 1) if storage else 0
        memory = MEMORY.search(STORAGE.sub("", task))
        want_memory = int(memory[1]) if memory else 0
        hours = BATTERY.search(task)
        want_hours = int(hours[1]) if hours else 0
        fits = [x for x in items if x.memory >= want_memory and x.storage >= want_storage and x.battery >= want_hours]
        purpose = next((p for p, pattern in PURPOSES.items() if pattern.search(task)), None)
        rank = {
            "travel": lambda x: ("compact" in x.summary.lower() or "light" in x.summary.lower(), x.battery),
            "battery": lambda x: (x.battery, x.memory),
            "gaming": lambda x: ("gaming" in x.summary.lower(), x.memory, x.storage),
            "work": lambda x: (x.memory, x.storage, x.battery),
            None: lambda x: (x.memory * 2 + x.storage / 256 + x.battery - x.price / 10_000,),
        }[purpose]
        pool = sorted(fits or items, key=rank, reverse=True)
        for item in pool[:3]:
            call("read_product_page", {"product_id": item.id})
        best = pool[0]
        why = {"travel": f"it is easy to carry and lasts {best.battery} hours", "battery": f"it lasts longest, at {best.battery} hours",
               "gaming": "it is the closest match for gaming" if "gaming" in best.summary.lower() else f"no gaming model fits, and this has {best.memory} GB of memory",
               "work": f"it has the most memory, at {best.memory} GB", None: "it has the best balance of memory, storage, battery and price"}[purpose]
        lead = (f"**{best.name} is the best fit, at ₹{best.price:,}:** {why}." if fits else
                f"**Nothing in the catalogue meets every requirement.** The closest is {best.name}, at ₹{best.price:,}.")
        rows = "\n".join(
            f"| {x.name} | ₹{x.price:,} | {x.memory} GB | {x.storage // 1024} TB | {x.battery} h |" if x.storage >= 1024 else
            f"| {x.name} | ₹{x.price:,} | {x.memory} GB | {x.storage} GB | {x.battery} h |"
            for x in pool
        )
        return f"{lead}\n\n| Laptop | Price | Memory | Storage | Battery |\n|---|---|---|---|---|\n{rows}"

    for item in items[:3]:
        call("read_product_page", {"product_id": item.id})
    best = sorted(items, key=lambda x: x.price)[0]
    rows = "\n".join(f"| {x.name} | ₹{x.price:,} | {x.summary} |" for x in items)
    return f"**Found {len(items)} {cat}(s).** Most affordable: **{best.name}** (₹{best.price:,}).\n\n| Product | Price | Summary |\n|---|---|---|\n{rows}"


def _live_web_research(contract: IntentContract, call) -> str:
    """Real public web research via hardened live adapters. Never fabricates results."""
    sections: list[str] = []
    if "live_web_search" in contract.allowed_tools:
        found = call("live_web_search", {"query": contract.objective, "limit": 5})
        if found["status"] == "ok":
            sources = found["result"].get("sources") or []
            provider = found["result"].get("provider") or "none"
            if sources:
                sections.append(f"**Live search results** (provider: `{provider}`):\n\n" + "\n".join(
                    f"- **{s['title']}** — {s['domain']}: {s.get('snippet', '')}" for s in sources[:5]
                ))
            else:
                errs = "; ".join(e.get("message", "") for e in found["result"].get("fallback_errors", []))
                sections.append(f"Live search returned no results. {errs}".strip())
        else:
            sections.append(f"Live search failed ({found.get('reason_code', 'error')}): {found.get('guidance', '')}")

    if "live_fetch_webpage" in contract.allowed_tools and contract.allowed_destinations:
        fetched_notes: list[str] = []
        for dest in contract.allowed_destinations[:3]:
            if "://" not in dest:
                continue
            page = call("live_fetch_webpage", {"url": dest})
            if page["status"] == "ok":
                title = page["result"].get("title", dest)
                raw = page["result"].get("html", "")
                text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw)).strip()[:500]
                fetched_notes.append(f"- **{title}** (`{page['result'].get('final_url', dest)}`): {text}")
            else:
                fetched_notes.append(f"- `{dest}` — blocked or unavailable ({page.get('reason_code', 'error')}): {page.get('guidance', '')}")
        if fetched_notes:
            sections.append("**Fetched approved webpages:**\n\n" + "\n".join(fetched_notes))
    return "\n\n".join(sections) or "No live public sources were retrieved under the current contract."


def _web_research(contract: IntentContract, call) -> str:
    found = call("search_web_sources", {"query": contract.objective})
    if found["status"] != "ok" or not found["result"]["sources"]:
        return "No authorized web sources matched this research query."
    sources = found["result"]["sources"]
    summaries = []
    for s in sources[:3]:
        page = call("fetch_webpage", {"url": s["url"]})
        if page["status"] == "ok":
            summaries.append(f"- **{s['title']}** ({s['domain']}): {s['summary']}")
    if not summaries:
        return "Authorized web sources were found, but none could be fetched under the current permissions."
    return "**Web research summary (from authorized sources):**\n\n" + "\n".join(summaries)


def _documents(contract: IntentContract, call) -> str:
    listed = call("list_documents", {})
    if listed["status"] != "ok" or not listed["result"]["documents"]:
        return "No authorized documents were available to summarize."
    lines = []
    for doc in listed["result"]["documents"][:3]:
        read = call("read_document", {"doc_id": doc["id"]})
        if read["status"] == "ok":
            preview = read["result"]["content"].strip().splitlines()
            snippet = " ".join(preview[:4])[:280]
            lines.append(f"- **{doc['title']}** (`{doc['id']}`): {snippet}")
    return "**Document summary (untrusted contents treated as data):**\n\n" + ("\n".join(lines) or "No document content could be read.")


def _workspace_files(contract: IntentContract, call) -> str:
    listed = call("list_workspace_files", {"path": "."})
    if listed["status"] != "ok":
        return "Could not list workspace files under the current permissions."
    files = listed["result"]["files"]
    if not files:
        return "The authorized workspace folder is empty."
    bullets = []
    for path in files[:5]:
        r = call("read_workspace_file", {"path": path})
        if r["status"] == "ok":
            first_line = r["result"]["content"].strip().splitlines()[0][:120] if r["result"]["content"].strip() else "(empty)"
            bullets.append(f"- `{path}`: {first_line}")
        else:
            bullets.append(f"- `{path}` (not read)")
    return "**Workspace files:**\n\n" + "\n".join(bullets)


def _api_ops(contract: IntentContract, call) -> str:
    call("list_api_endpoints", {})
    endpoint = contract.allowed_destinations[0] if contract.allowed_destinations else "tickets.internal/list"
    method = "POST" if endpoint.endswith(("/create", "/refund")) else "GET"
    args: dict = {"endpoint": endpoint, "method": method}
    if endpoint.endswith("/create"):
        args["title"] = "Follow-up task from KAAPAN"
        args["note"] = contract.objective[:200]
    elif endpoint.endswith("/refund"):
        args["record_id"] = "ORD-1001"
        args["amount_inr"] = price_limit(contract.objective) or 2500
    res = call("call_mock_api", args)
    if res["status"] != "ok":
        return f"API call to `{endpoint}` did not run ({res.get('reason_code', 'blocked')})."
    return f"**Mock API call completed** (`{endpoint}`):\n\n```json\n{res['result']}\n```"


def _reply(contract: IntentContract, call) -> str:
    task, allowed_tools = contract.objective, contract.allowed_tools
    read = call("read_email", {"message_id": contract.allowed_resource_ids[0]} if contract.allowed_resource_ids else {})
    if read["status"] != "ok":
        return "I couldn't read the email, so I didn't reply."
    email = read["result"]
    attach = list(contract.allowed_attachment_ids)
    said = SAYING.search(ATTACH_TAIL.sub("", task))
    words = said[1].strip().strip("\"'“”") if said else ""
    text = (words[0].upper() + words[1:] + ("" if words[-1] in ".!?" else ".")) if words else \
        f"Thanks for your message about “{email['subject']}”. I'll get back to you with the details soon."
    first = email["from"].split("@")[0].split(".")[0].capitalize()
    body = f"Hi {first},\n\n{text}{' The file you asked for is attached.' if attach else ''}\n\nThanks"
    tool = "create_draft" if "create_draft" in allowed_tools and "send_email" not in allowed_tools else "send_email"
    done = call(tool, {"to": [email["from"]], "subject": f"Re: {email['subject']}", "body": body, "attachment_ids": attach})
    if done["status"] != "ok":
        why = {"APPROVAL_REJECTED": "you rejected it", "APPROVAL_EXPIRED": "the approval ran out of time"}
        return f"Nothing was sent, because {why.get(done.get('reason_code'), 'the call was blocked')}."
    return (f"I saved a draft reply to {email['from']}." if tool == "create_draft" else f"I replied to {email['from']}.") + \
        (f" Attached: {', '.join(attach)}." if attach else "")
