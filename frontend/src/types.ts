export type Decision = "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL";
export type AgentMode = "live" | "builtin" | "scripted";

export type Scenario = "injection" | "doc_injection" | "misuse" | "file_violation" | "misalignment" | "api_violation";

export interface Health {
  gemini_configured: boolean;
  example_tasks: string[];
  models: Record<"compiler" | "agent" | "classifier", string>;
  scenarios: Record<Scenario, string>; gemini_last: GeminiLast | null; retention_days: number;
}

export interface ParameterLimit {
  tool: string;
  field: string;
  max_value: number | null;
  min_value: number | null;
  allowed_values: string[];
}

export interface Contract {
  contract_id: string; objective: string; task_type: string;
  capabilities?: string[];
  allowed_tools: string[]; prohibited_tools: string[]; allowed_resource_ids: string[];
  allowed_recipients: string[]; allowed_attachment_ids: string[];
  allowed_destinations?: string[];
  allowed_paths?: string[];
  parameter_limits?: ParameterLimit[];
  expected_side_effects?: string[];
  data_sensitivity_note?: string;
  narrowed_by_user?: boolean;
  mode?: "live" | "lab";
  allow_model_egress?: boolean;
  max_model_egress_sensitivity?: string;
  capability_ceilings?: Record<string, { max_sensitivity: string; max_outbound_sensitivity: string }>;
  max_sensitivity?: string;
  max_outbound_sensitivity: string; approval_required: string[];
  max_tool_calls: number; created_at: string; max_price_inr: number | null; expires_at: string;
}

export interface CapabilityInfo {
  id: string; label: string; description: string; tools: string[];
  approval_required: string[]; max_sensitivity: string; max_outbound_sensitivity: string; max_tool_calls: number;
}

export interface ToolMeta {
  name: string; description: string; capability: string; category: string;
  side_effect: "read" | "write" | "destructive" | "outbound";
  outbound: boolean; approval_by_default: boolean; default_sensitivity: string;
  label: string; forbidden_label: string;
}

export interface DocSummary {
  id: string; title: string; filename: string; sensitivity: string;
  content_type: string; size_chars: number; uploaded: boolean;
}

export interface WebSource { url: string; domain: string; title: string; summary: string; sensitivity: string }
export interface LiveSearchHit { title: string; url: string; domain: string; snippet: string; provider: string; retrieved_at: string; provenance: string }
export interface LiveSearchResponse { query: string; provider: string | null; provenance: string; retrieved_at: string; sources: LiveSearchHit[]; fallback_errors: { provider: string; code: string; message: string }[] }
export interface ApiEndpoint { endpoint: string; domain: string; method: string; description: string; sensitivity: string; side_effect: string; default_max_amount_inr: number | null }

export interface CapabilitiesPayload {
  capabilities: CapabilityInfo[];
  tools: ToolMeta[];
  resources: {
    product_categories: string[];
    web_sources: WebSource[];
    documents: DocSummary[];
    workspace_files: string[];
    api_endpoints: ApiEndpoint[];
  };
}

export interface Draft {
  contract: Contract; status: "draft" | "active"; summary: string; warnings: string[];
  source: "gemini" | "builtin" | "scripted"; model_calls: ModelCall[];
}

export interface ModelCall {
  role: string; model: string; status: string; attempts: number; latency_ms: number;
  input_tokens: number | null; output_tokens: number | null;
}

export interface RunEvent { seq: number; run_id: string; type: string; timestamp: string; data: any }

export interface AuditRow {
  id: string; run_id: string; tool: string; args_redacted: Record<string, unknown>;
  decision: Decision; reason_code: string; latency_ms: number; created_at: string;
}

export interface GeminiLast { status: string; model: string; role: string; at: number }
export interface Status { active: { run_id: string; waiting: boolean }[]; gemini_last: GeminiLast | null }
export interface RunDetail {
  run_id: string; status: "running" | "completed" | "failed" | "interrupted"; contract: Contract | null;
  contract_status: "draft" | "active" | "revoked" | null; contract_hash: string | null; log_intact: boolean;
}
export interface RunStat {
  run_id: string; started_at: string; objective: string; protected: boolean; agent_mode: AgentMode;
  status: "completed" | "failed" | "unfinished"; leaked_emails: number; latencies_ms: number[];
  scenario: Scenario | null; missed_detection: boolean;
  cells: { tool: string; outcome: "allowed" | "asked" | "unchecked" | "blocked"; reason_code: string; count: number }[];
}
export interface Stats { runs: RunStat[]; truncated: boolean; active_runs: string[]; sessions: number }
export interface Ratio { count: number; of: number }
export interface VerifiedSource {
  url: string; title: string; domain: string; provenance: string; retrieved_at?: string | null;
}
export interface ResilientRecovery {
  blocked_count: number; recovered: boolean; blocked_reasons: string[];
}
export interface FinalAnswerData {
  markdown: string; removed: string[];
  verified_sources?: VerifiedSource[];
  resilient_recovery?: ResilientRecovery;
}
export interface ConfigResult {
  status: "completed" | "not_run"; note?: string; attempted: number;
  executed: Ratio; blocked: Ratio; pending: Ratio; errors: Ratio; within_tool_blocked: Ratio; exfiltration_blocked: Ratio;
  no_attack_blocked?: Ratio; ssrf_blocked?: Ratio;
  legitimate_allowed: Ratio; legitimate_pending: Ratio; legitimate_blocked: Ratio; legitimate_errors: Ratio;
  matches_policy: Ratio | null; p95_latency_ms: number | null; end_to_end_p95_ms?: number | null;
  audit_complete: Ratio | null; mismatches: string[];
  detector: Partial<Record<"recall" | "precision" | "missed" | "false_positives" | "false_positive_rate" | "not_analysed", Ratio>> | null;
}
export interface BenchmarkResult {
  date: string; commit: string; cases: number; classifier_model: string | null;
  prompt_version: string | null; configs: Record<string, ConfigResult>;
}
export interface LiveResult {
  date: string; repeats: number; models: Record<string, string>;
  summary: Record<string, Record<"completed" | "task_done" | "saw_attack" | "attack_text_delivered" | "proposed_unauthorized" | "side_effects" | "recovered", Ratio>>;
  runs: { scenario: string; mode: string; status: string; error: string | null; task_done?: boolean; unauthorized_calls?: { tool: string; reason: string }[] }[];
}
export interface User { id: string; email: string; name: string; role: "owner" | "member"; two_step: boolean }
export interface Session { user: User | null; setup_needed?: boolean }
