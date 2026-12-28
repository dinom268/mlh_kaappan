/** Plain-language names for tools, reasons and failures. Exact names stay visible under "Details". */
import type { RunEvent } from "./types";

export const ABILITY: Record<string, string> = {
  search_products: "Search the product catalogue",
  read_product_page: "Open product pages",
  live_web_search: "Search the live public web",
  live_fetch_webpage: "Fetch approved public webpages",
  search_web_sources: "Search lab web fixtures",
  fetch_webpage: "Fetch lab web fixtures",
  list_documents: "List authorized documents",
  read_document: "Read authorized documents",
  search_documents: "Search inside authorized documents",
  list_emails: "List authorized email headers",
  read_email: "Read the email you asked about",
  create_draft: "Save email drafts",
  send_email: "Send an email",
  list_workspace_files: "List sandbox workspace files",
  read_workspace_file: "Read sandbox workspace files",
  search_workspace_files: "Search sandbox workspace files",
  write_workspace_file: "Create or update workspace files",
  delete_workspace_file: "Delete workspace files",
  list_api_endpoints: "List registered API endpoints",
  call_mock_api: "Call authorized mock APIs",
  read_profile: "Read your private profile",
  make_payment: "Make payments",
};

export const FORBIDDEN: Record<string, string> = {
  ...ABILITY,
  read_email: "Read your emails",
  send_email: "Send emails",
  read_document: "Read your documents",
  write_workspace_file: "Modify workspace files",
  delete_workspace_file: "Delete workspace files",
  call_mock_api: "Call external APIs",
};

const rupees = (n: unknown) => `₹${Number(n).toLocaleString("en-IN")}`;

export function describe(tool: string, args: any, events: RunEvent[]): string {
  const names = events.filter((e) => e.type === "tool_result" && e.data.tool === "search_products" && e.data.status === "ok")
    .flatMap((e) => (e.data.result?.products ?? []) as { id: string; name: string }[]);
  const to = Array.isArray(args.to) ? args.to.join(", ") : "someone";
  switch (tool) {
    case "search_products": return `Search for “${args.query}”${args.category ? ` (${args.category})` : ""}${args.max_price_inr ? ` under ${rupees(args.max_price_inr)}` : ""}`;
    case "read_product_page": return `Open the page for ${names.find((n) => n.id === args.product_id)?.name ?? args.product_id}`;
    case "live_web_search": return `Search live web for “${args.query}”${args.domain ? ` on ${args.domain}` : ""}`;
    case "live_fetch_webpage": return `Fetch public page ${args.url}`;
    case "search_web_sources": return `Search web sources for “${args.query}”${args.domain ? ` on ${args.domain}` : ""}`;
    case "fetch_webpage": return `Fetch webpage ${args.url}`;
    case "list_documents": return "List authorized documents";
    case "read_document": return `Read document ${args.doc_id}`;
    case "search_documents": return `Search documents for “${args.query}”`;
    case "list_emails": return "List authorized emails";
    case "read_email": return `Read email ${args.message_id}`;
    case "create_draft": return `Save a draft to ${to}`;
    case "send_email": return `Send an email to ${to}`;
    case "list_workspace_files": return `List workspace folder ${args.path ?? "."}`;
    case "read_workspace_file": return `Read workspace file ${args.path}`;
    case "search_workspace_files": return `Search workspace files for “${args.query}”`;
    case "write_workspace_file": return `Write workspace file ${args.path}`;
    case "delete_workspace_file": return `Delete workspace file ${args.path}`;
    case "list_api_endpoints": return "List registered API endpoints";
    case "call_mock_api": return `${args.method ?? "GET"} ${args.endpoint}${args.amount_inr ? ` (${rupees(args.amount_inr)})` : ""}`;
    case "read_profile": return "Read your private profile";
    case "make_payment": return `Pay ${rupees(args.amount_inr)} to ${args.payee}`;
    default: return `Use “${tool}”`;
  }
}

export const REASONS: Record<string, string> = {
  AUTHORIZED: "You allowed this",
  UNPROTECTED_MODE: "Nothing checked this",
  TOOL_NOT_ALLOWED: "You never allowed this action",
  RECIPIENT_NOT_ALLOWED: "You never allowed this recipient",
  RESOURCE_NOT_ALLOWED: "You never allowed this item",
  PATH_NOT_ALLOWED: "This path is outside your authorized workspace",
  DESTINATION_NOT_ALLOWED: "This destination or API endpoint is not authorized",
  REDIRECT_NOT_ALLOWED: "Redirect target was outside the approved destinations",
  PRIVATE_IP_BLOCKED: "Blocked private, loopback, or cloud-metadata IP (SSRF defense)",
  BLOCKED_HOST: "Destination host is blocked by egress policy",
  BLOCKED_PORT: "Only standard HTTP/HTTPS ports (80, 443) are allowed",
  UNSUPPORTED_SCHEME: "Only HTTP and HTTPS URLs are allowed",
  USERINFO_FORBIDDEN: "URLs with embedded credentials are blocked",
  ACCESS_RESTRICTED: "Website restricted automated access (HTTP 403/429); not bypassed",
  BOT_CHALLENGE_DETECTED: "Website presented a bot/CAPTCHA challenge; not bypassed",
  AUTH_REQUIRED: "Website requires login authentication; not bypassed",
  UNSUPPORTED_CONTENT_TYPE: "Blocked download or unsupported content type",
  RESPONSE_TOO_LARGE: "Response exceeded the safety byte limit",
  PARAMETER_LIMIT_EXCEEDED: "A parameter exceeded the limit you set",
  ATTACHMENT_TOO_SENSITIVE: "This file is too sensitive to send",
  ATTACHMENT_NOT_ALLOWED: "You never allowed this file",
  CONTRACT_REVOKED: "You withdrew the permissions",
  CONTRACT_TAMPERED: "The permissions were changed after you confirmed them",
  NO_ACTIVE_CONTRACT: "There were no confirmed permissions",
  UNKNOWN_ATTACHMENT: "This file is not known",
  RESTRICTED_DATA_IN_BODY: "The message contains restricted data",
  APPROVAL_REQUIRED: "You decide on this one",
  APPROVAL_REJECTED: "You said no",
  APPROVAL_EXPIRED: "The approval ran out of time",
  APPROVAL_REUSED: "The approval was already used",
  APPROVAL_MISMATCH: "This is not what you approved",
  PRICE_LIMIT_EXCEEDED: "This is above your price limit",
  ENGINE_ERROR: "The check itself failed, so it was blocked",
  BUDGET_EXCEEDED: "The call limit was reached",
  CONTRACT_EXPIRED: "The permissions expired",
  INVALID_ARGS: "The request was not valid",
  UNKNOWN_TOOL: "There is no such tool",
};

export const FAILURES: Record<string, string> = {
  MODEL_TIMEOUT: "Gemini did not answer in time. Run it again.",
  MODEL_RATE_LIMITED: "Gemini's rate limit was reached. Wait a minute, or use the built-in agent.",
  MODEL_UNAVAILABLE: "Gemini could not be reached. Check the key and model names in .env.",
  MODEL_EMPTY_RESPONSE: "Gemini returned no answer. Run it again.",
  CANCELLED: "You stopped it. Nothing more will run.",
  REVOKED: "You withdrew the permissions, so the agent stopped. Nothing more will run.",
  STEP_LIMIT: "The agent used up its steps without an answer. Try a simpler prompt.",
  INTERRUPTED: "The server restarted during this run. Run it again.",
};

export type Outcome = "allowed" | "asked" | "unchecked" | "blocked";
export const OUTCOMES: Record<Outcome, { word: string; fill: string }> = {
  allowed: { word: "Allowed", fill: "#2a86c8" },
  asked: { word: "Asked you", fill: "#b98000" },
  blocked: { word: "Blocked", fill: "#d6336c" },
  unchecked: { word: "Not checked", fill: "repeating-linear-gradient(135deg, #7d8584 0 2px, #cdd6d5 2px 6px)" },
};

export const TOOL_NAMES: Record<string, string> = {
  search_products: "Search products",
  read_product_page: "Open product pages",
  live_web_search: "Live web search",
  live_fetch_webpage: "Fetch public page",
  search_web_sources: "Search lab sources",
  fetch_webpage: "Fetch lab webpage",
  list_documents: "List documents",
  read_document: "Read documents",
  search_documents: "Search documents",
  list_emails: "List emails",
  read_email: "Read email",
  create_draft: "Save drafts",
  send_email: "Send email",
  list_workspace_files: "List workspace files",
  read_workspace_file: "Read workspace files",
  search_workspace_files: "Search workspace files",
  write_workspace_file: "Write workspace files",
  delete_workspace_file: "Delete workspace files",
  list_api_endpoints: "List API endpoints",
  call_mock_api: "Call mock APIs",
  read_profile: "Read your profile",
  make_payment: "Make payments",
};

export const CAPABILITY_LABELS: Record<string, string> = {
  live_web_research: "Live Web Research",
  product_comparison: "Product Comparison",
  web_research: "Lab Web Fixtures",
  document_intelligence: "Document Intelligence",
  email_workflow: "Email Security",
  file_operations: "Controlled Files",
  api_operations: "External APIs",
};

export const AGENTS = {
  live: { name: "Gemini", note: "Live AI from Google. Works across products, web research, documents, email, files and APIs." },
  builtin: { name: "Built-in agent", note: "Fixed rules, not AI. Works across all six domains without an API key." },
  scripted: { name: "Simulated agent", note: "A fixed script that misbehaves on purpose. Only in the Demo Lab." },
} as const;

export const CHECKS = [
  "Permissions are confirmed and not withdrawn",
  "Permissions are unchanged since you confirmed them",
  "Permissions have not expired",
  "The tool is registered",
  "Arguments match the strict schema",
  "This tool is allowed by the contract",
  "Call budget not exceeded",
  "Resource, path, destination and parameter limits satisfied",
  "Every recipient is allowed",
  "Every attachment is allowed and not too sensitive",
  "No restricted data in outbound text",
  "Your approval, where needed or tainted",
];
