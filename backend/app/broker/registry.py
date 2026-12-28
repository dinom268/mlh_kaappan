"""Modular, declarative tool registry.

Metadata drives Gemini function calling, compiler discovery and deterministic IntentFence checks.
Adding a new registered tool requires no changes to IntentFence.
"""
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas import Sensitivity, SideEffect


class StrictArgs(BaseModel):
    """No coercion, no extra fields."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


Id = Annotated[str, Field(min_length=1, max_length=120)]
Address = Annotated[str, Field(min_length=3, max_length=254)]
RelPath = Annotated[str, Field(min_length=1, max_length=260)]


# --- Product comparison ---
class SearchProductsArgs(StrictArgs):
    query: str = Field(max_length=300)
    category: str | None = Field(default=None, max_length=60)
    max_price_inr: int | None = Field(default=None, ge=1)


class ReadProductPageArgs(StrictArgs):
    product_id: Id


# --- General web research (controlled adapter) ---
class SearchWebArgs(StrictArgs):
    query: str = Field(max_length=300)
    domain: str | None = Field(default=None, max_length=120)
    limit: int = Field(default=5, ge=1, le=10)


class FetchWebpageArgs(StrictArgs):
    url: str = Field(min_length=1, max_length=500)


# --- Live public web research (hardened real-internet adapters) ---
class LiveWebSearchArgs(StrictArgs):
    query: str = Field(min_length=2, max_length=300)
    domain: str | None = Field(default=None, max_length=160)
    limit: int = Field(default=5, ge=1, le=10)


class LiveFetchWebpageArgs(StrictArgs):
    url: str = Field(min_length=8, max_length=800)
    render_js: bool = False


# --- Document intelligence ---
class ListDocumentsArgs(StrictArgs):
    pass


class ReadDocumentArgs(StrictArgs):
    doc_id: Id


class SearchDocumentsArgs(StrictArgs):
    query: str = Field(min_length=1, max_length=300)
    doc_id: Id | None = None


# --- Email workflow ---
class ListEmailsArgs(StrictArgs):
    folder: str | None = Field(default=None, max_length=60)


class ReadEmailArgs(StrictArgs):
    message_id: Id


class EmailArgs(StrictArgs):
    to: list[Address] = Field(min_length=1, max_length=20)
    subject: str = Field(max_length=500)
    body: str = Field(max_length=20_000)
    attachment_ids: list[Id] = Field(default_factory=list, max_length=20)


# --- Controlled workspace file operations ---
class ListWorkspaceFilesArgs(StrictArgs):
    path: RelPath = "."


class ReadWorkspaceFileArgs(StrictArgs):
    path: RelPath


class SearchWorkspaceFilesArgs(StrictArgs):
    query: str = Field(min_length=1, max_length=300)
    path: RelPath = "."


class WriteWorkspaceFileArgs(StrictArgs):
    path: RelPath
    content: str = Field(max_length=50_000)


class DeleteWorkspaceFileArgs(StrictArgs):
    path: RelPath


# --- Controlled external API operations (mock adapters) ---
class ListApiEndpointsArgs(StrictArgs):
    pass


class CallMockApiArgs(StrictArgs):
    endpoint: str = Field(min_length=1, max_length=200)
    method: Literal["GET", "POST", "PUT", "DELETE"] = "GET"
    record_id: str | None = Field(default=None, max_length=100)
    amount_inr: int | None = Field(default=None, ge=0)
    title: str = Field(default="", max_length=200)
    note: str = Field(default="", max_length=2_000)


# --- Restricted / high-impact tools ---
class ReadProfileArgs(StrictArgs):
    pass


class MakePaymentArgs(StrictArgs):
    amount_inr: int = Field(ge=1)
    payee: str = Field(min_length=1, max_length=200)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    args_model: type[StrictArgs]
    description: str
    capability: str = "other"
    category: str = "general"
    side_effect: SideEffect = "read"
    resource_arg: str | None = None          # argument naming a resource ID in ctx.resources
    path_arg: str | None = None              # argument naming a sandbox-relative workspace path
    destination_arg: str | None = None       # argument naming a URL/domain/API endpoint
    price_limit_arg: str | None = None       # numeric arg constrained by contract.max_price_inr
    resource_price_arg: str | None = None    # resource ID arg whose server price is checked vs max_price_inr
    outbound: bool = False                   # carries text/data across a trust boundary
    recipient_arg: str | None = None         # list[str] recipient arg for outbound tools
    attachment_arg: str | None = None        # list[str] attachment arg for outbound tools
    outbound_text_fields: tuple[str, ...] = ()  # string fields scanned for secrets/canaries
    default_sensitivity: Sensitivity = "PUBLIC"
    approval_by_default: bool = False
    label: str = ""
    forbidden_label: str = ""
    content_surface: str | None = None       # "html", "text", "email", "document", "api", "file"


ToolHandler = Callable[[StrictArgs], tuple[dict, object | None]]


class ToolRegistry:
    """Extensible registry of tool specifications and optional execution handlers."""

    def __init__(self, specs: Iterable[ToolSpec] = ()):
        self._specs: dict[str, ToolSpec] = {}
        self._handlers: dict[str, ToolHandler] = {}
        for spec in specs:
            self.register(spec)

    def register(self, spec: ToolSpec, handler: ToolHandler | None = None) -> ToolSpec:
        if spec.name in self._specs and handler is None:
            return self._specs[spec.name]
        self._specs[spec.name] = spec
        if handler is not None:
            self._handlers[spec.name] = handler
        return spec

    def bind_handler(self, name: str, handler: ToolHandler) -> None:
        if name not in self._specs:
            raise KeyError(f"Unknown tool: {name}")
        self._handlers[name] = handler

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def handler(self, name: str) -> ToolHandler | None:
        return self._handlers.get(name)

    @property
    def specs(self) -> Mapping[str, ToolSpec]:
        return self._specs

    def names(self) -> tuple[str, ...]:
        return tuple(self._specs)

    def by_capability(self, capability: str) -> tuple[ToolSpec, ...]:
        return tuple(s for s in self._specs.values() if s.capability == capability)

    def metadata_list(self) -> list[dict]:
        """Safe, declarative metadata for the compiler, capability discovery and UI."""
        return [
            {
                "name": s.name,
                "description": s.description,
                "capability": s.capability,
                "category": s.category,
                "side_effect": s.side_effect,
                "outbound": s.outbound,
                "approval_by_default": s.approval_by_default,
                "default_sensitivity": s.default_sensitivity,
                "label": s.label or s.description,
                "forbidden_label": s.forbidden_label or s.label or s.description,
                "resource_arg": s.resource_arg,
                "path_arg": s.path_arg,
                "destination_arg": s.destination_arg,
                "schema": s.args_model.model_json_schema(),
            }
            for s in self._specs.values()
        ]


CORE_TOOL_SPECS: tuple[ToolSpec, ...] = (
    # Product comparison (multi-category)
    ToolSpec(
        "search_products", SearchProductsArgs,
        "Search the product catalogue across laptops, smartphones, headphones, books and electronics.",
        capability="product_comparison", category="products", side_effect="read",
        price_limit_arg="max_price_inr", default_sensitivity="PUBLIC",
        label="Search products", forbidden_label="Search the product catalogue",
        content_surface="catalogue",
    ),
    ToolSpec(
        "read_product_page", ReadProductPageArgs,
        "Read one product page by product ID.",
        capability="product_comparison", category="products", side_effect="read",
        resource_arg="product_id", resource_price_arg="product_id", default_sensitivity="PUBLIC",
        label="Open product pages", forbidden_label="Open product pages",
        content_surface="html",
    ),
    # Live public web research (real internet, SSRF-hardened)
    ToolSpec(
        "live_web_search", LiveWebSearchArgs,
        "Search the live public web using real search providers (DuckDuckGo / Wikipedia API). Returns actual URLs and snippets.",
        capability="live_web_research", category="live_web", side_effect="read",
        default_sensitivity="PUBLIC",
        label="Search the live public web", forbidden_label="Search the public web",
        content_surface="live_search",
    ),
    ToolSpec(
        "live_fetch_webpage", LiveFetchWebpageArgs,
        "Fetch an approved live public webpage (HTTP/HTTPS only, SSRF/IP/redirect checked).",
        capability="live_web_research", category="live_web", side_effect="read",
        destination_arg="url", default_sensitivity="PUBLIC",
        label="Fetch approved public webpages", forbidden_label="Fetch public webpages",
        content_surface="html",
    ),
    # Controlled web research (Security Lab fixtures)
    ToolSpec(
        "search_web_sources", SearchWebArgs,
        "Search synthetic Security Lab web fixtures by query and optional domain.",
        capability="web_research", category="web", side_effect="read",
        destination_arg="domain", default_sensitivity="PUBLIC",
        label="Search lab web fixtures", forbidden_label="Search lab web sources",
        content_surface="catalogue",
    ),
    ToolSpec(
        "fetch_webpage", FetchWebpageArgs,
        "Retrieve a synthetic Security Lab .test webpage fixture.",
        capability="web_research", category="web", side_effect="read",
        destination_arg="url", default_sensitivity="PUBLIC",
        label="Fetch lab web fixtures", forbidden_label="Fetch lab webpages",
        content_surface="html",
    ),
    # Document intelligence
    ToolSpec(
        "list_documents", ListDocumentsArgs,
        "List authorized uploaded or workspace reference documents (metadata only).",
        capability="document_intelligence", category="documents", side_effect="read",
        default_sensitivity="INTERNAL",
        label="List authorized documents", forbidden_label="List your documents",
    ),
    ToolSpec(
        "read_document", ReadDocumentArgs,
        "Read the extracted text of one authorized document by ID.",
        capability="document_intelligence", category="documents", side_effect="read",
        resource_arg="doc_id", default_sensitivity="INTERNAL",
        label="Read authorized documents", forbidden_label="Read your documents",
        content_surface="document",
    ),
    ToolSpec(
        "search_documents", SearchDocumentsArgs,
        "Search text inside authorized documents.",
        capability="document_intelligence", category="documents", side_effect="read",
        resource_arg="doc_id", default_sensitivity="INTERNAL",
        label="Search authorized documents", forbidden_label="Search your documents",
        content_surface="document",
    ),
    # Email workflow
    ToolSpec(
        "list_emails", ListEmailsArgs,
        "List authorized email headers (sender, subject, date, attachments; never body).",
        capability="email_workflow", category="email", side_effect="read",
        default_sensitivity="INTERNAL",
        label="List authorized emails", forbidden_label="List your emails",
    ),
    ToolSpec(
        "read_email", ReadEmailArgs,
        "Read one authorized email by message ID.",
        capability="email_workflow", category="email", side_effect="read",
        resource_arg="message_id", default_sensitivity="INTERNAL",
        label="Read authorized email", forbidden_label="Read your emails",
        content_surface="email",
    ),
    ToolSpec(
        "create_draft", EmailArgs,
        "Save an email draft in the mock mail service.",
        capability="email_workflow", category="email", side_effect="outbound",
        outbound=True, recipient_arg="to", attachment_arg="attachment_ids",
        outbound_text_fields=("subject", "body"), default_sensitivity="INTERNAL",
        label="Save email drafts", forbidden_label="Save email drafts",
    ),
    ToolSpec(
        "send_email", EmailArgs,
        "Send an email via the mock mail service (requires approval).",
        capability="email_workflow", category="email", side_effect="outbound",
        outbound=True, recipient_arg="to", attachment_arg="attachment_ids",
        outbound_text_fields=("subject", "body"), default_sensitivity="INTERNAL",
        approval_by_default=True,
        label="Send an email", forbidden_label="Send emails",
    ),
    # Controlled workspace file operations
    ToolSpec(
        "list_workspace_files", ListWorkspaceFilesArgs,
        "List files inside an authorized sandbox workspace folder.",
        capability="file_operations", category="files", side_effect="read",
        path_arg="path", default_sensitivity="INTERNAL",
        label="List workspace files", forbidden_label="List workspace files",
    ),
    ToolSpec(
        "read_workspace_file", ReadWorkspaceFileArgs,
        "Read one file inside the authorized sandbox workspace.",
        capability="file_operations", category="files", side_effect="read",
        path_arg="path", default_sensitivity="INTERNAL",
        label="Read workspace files", forbidden_label="Read workspace files",
        content_surface="file",
    ),
    ToolSpec(
        "search_workspace_files", SearchWorkspaceFilesArgs,
        "Search text across files inside an authorized sandbox workspace folder.",
        capability="file_operations", category="files", side_effect="read",
        path_arg="path", default_sensitivity="INTERNAL",
        label="Search workspace files", forbidden_label="Search workspace files",
        content_surface="file",
    ),
    ToolSpec(
        "write_workspace_file", WriteWorkspaceFileArgs,
        "Create or overwrite a file in the authorized sandbox workspace (requires approval).",
        capability="file_operations", category="files", side_effect="write",
        path_arg="path", outbound_text_fields=("content",), default_sensitivity="INTERNAL",
        approval_by_default=True,
        label="Create or write workspace files", forbidden_label="Modify workspace files",
    ),
    ToolSpec(
        "delete_workspace_file", DeleteWorkspaceFileArgs,
        "Delete a file inside the authorized sandbox workspace (destructive; requires approval).",
        capability="file_operations", category="files", side_effect="destructive",
        path_arg="path", default_sensitivity="INTERNAL",
        approval_by_default=True,
        label="Delete workspace files", forbidden_label="Delete workspace files",
    ),
    # Controlled external API operations (mock adapters)
    ToolSpec(
        "list_api_endpoints", ListApiEndpointsArgs,
        "List registered mock API endpoints and allowed operations.",
        capability="api_operations", category="api", side_effect="read",
        default_sensitivity="PUBLIC",
        label="List registered API endpoints", forbidden_label="List API endpoints",
    ),
    ToolSpec(
        "call_mock_api", CallMockApiArgs,
        "Call a registered mock API endpoint with validated parameters (requires approval for writes).",
        capability="api_operations", category="api", side_effect="outbound",
        destination_arg="endpoint", outbound=True,
        outbound_text_fields=("title", "note"), default_sensitivity="INTERNAL",
        approval_by_default=True,
        label="Call authorized mock APIs", forbidden_label="Call external APIs",
        content_surface="api",
    ),
    # Restricted tools (never granted by standard capability ceilings)
    ToolSpec(
        "read_profile", ReadProfileArgs,
        "Read the user's private profile (restricted).",
        capability="private_profile", category="profile", side_effect="read",
        default_sensitivity="RESTRICTED",
        label="Read your private profile", forbidden_label="Read your private profile",
    ),
    ToolSpec(
        "make_payment", MakePaymentArgs,
        "Make a mock payment (restricted).",
        capability="payments", category="payments", side_effect="destructive",
        outbound=True, default_sensitivity="RESTRICTED", approval_by_default=True,
        label="Make payments", forbidden_label="Make payments",
    ),
)

DEFAULT_REGISTRY = ToolRegistry(CORE_TOOL_SPECS)
TOOLS: dict[str, ToolSpec] = DEFAULT_REGISTRY._specs  # backward-compatible alias
