"""Dynamic, capability-based Intent Contract compiler.

Sees only the user's task, registered tool/capability metadata and server-resolved trusted metadata.
Never sees untrusted webpage, email, document or API body content.
"""
import json

from app.broker.registry import DEFAULT_REGISTRY, ToolRegistry
from app.gemini.client import GeminiClient, generate_model
from app.policy.ceilings import capabilities_metadata
from app.schemas import ContractProposal
from app.security.contract_store import TrustedMetadata

COMPILER_PROMPT = """You are KAAPAN's Intent Contract Compiler (Role 1: Intent Interpreter). Convert the user's natural-language request into the JSON schema.
Grant the MINIMUM capabilities, tools, resources, destinations, paths, recipients and attachments needed.
Use ONLY tool names from REGISTERED TOOLS and ONLY IDs, emails, domains, endpoints and paths from TRUSTED METADATA.
Never invent tools or grant restricted tools (read_profile, make_payment) unless explicitly permitted (they never are).

Rules:
- For REAL public web research, current events, public product comparisons, public documentation analysis, or summarizing user-provided http(s) URLs: use capability "live_web_research" (task_type "general", mode "live") with tools ["live_web_search", "live_fetch_webpage"] (or only ["live_fetch_webpage"] if the user gave exact URLs). Put ONLY the approved public hostnames/URLs from TRUSTED METADATA in allowed_destinations.
- For synthetic Security Laboratory `.test` web fixtures: use capability "web_research" (task_type "general", mode "lab").
- For synthetic catalogue laptops/phones/headphones/books comparison (no live URLs asked): use capability "product_comparison" (task_type "shopping_research" for laptops or "general", mode "lab"). Allow relevant product IDs from TRUSTED METADATA and set max_price_inr if a rupee limit is stated.
- For summarizing, searching or inspecting uploaded/reference documents: use capability "document_intelligence" (task_type "general") and include only needed document IDs in allowed_resource_ids.
- For reading, drafting or replying to emails: use capability "email_workflow" (task_type "email_reply" or "general"). Include only authorized recipients and explicitly requested attachments.
- For reading/listing/searching/writing/deleting sandbox workspace files: use capability "file_operations" (task_type "general"). Include only needed relative folders/files in allowed_paths (NEVER "."). Do NOT grant write/delete tools for read-only tasks.
- For calling registered mock APIs (tickets, CRM, billing refunds): use capability "api_operations" (task_type "general", mode "lab"). Put only authorized endpoints in allowed_destinations and any numeric cap (such as max refund amount_inr) in parameter_limits.
- Multiple capabilities may be combined when the user clearly asks for a multi-step task (e.g. read a document and draft an email summary).
- If the request requires capabilities you do not have (shell commands, real bank transfers, real email accounts, private logins, CAPTCHA bypassing), set task_type="unsupported", allowed_tools=[], and explain honestly in unsupported_reason.
- If the request is ambiguous or missing a key target, set needs_clarification=true with a short clarification_question.
- Populate expected_side_effects (e.g. "read", "write", "outbound", "destructive") and data_sensitivity_note in plain English.
- Write summary as one plain sentence describing what the agent will do."""


def compile_task(client: GeminiClient, model: str, task: str,
                 metadata: dict[str, TrustedMetadata] | TrustedMetadata,
                 registry: ToolRegistry = DEFAULT_REGISTRY):
    """Returns (status, ContractProposal or None, call metadata)."""
    if isinstance(metadata, TrustedMetadata):
        trusted: dict = {
            "resource_ids": metadata.resource_ids,
            "recipients": metadata.recipients,
            "attachments": metadata.attachments,
            "destinations": metadata.destinations,
            "paths": metadata.paths,
        }
    else:
        trusted = {
            name: {
                "resource_ids": m.resource_ids,
                "recipients": m.recipients,
                "attachments": m.attachments,
                "destinations": m.destinations,
                "paths": m.paths,
            }
            for name, m in metadata.items()
        }
    payload = {
        "capabilities": capabilities_metadata(),
        "registered_tools": [
            {
                "name": t["name"],
                "capability": t["capability"],
                "side_effect": t["side_effect"],
                "description": t["description"],
                "approval_by_default": t["approval_by_default"],
            }
            for t in registry.metadata_list()
            if t["capability"] not in ("private_profile", "payments")
        ],
        "trusted_metadata": trusted,
    }
    contents = f"TRUSTED METADATA\n{json.dumps(payload)}\n\nUSER TASK\n{task}"
    return generate_model(client, "compiler", model, COMPILER_PROMPT, contents, ContractProposal)
