"""Controlled multi-domain adapters behind KAAPAN's registered tools.

All data is synthetic (plus user-scoped uploaded documents and sandboxed workspace files).
No shell execution, no arbitrary filesystem access, no unrestricted external URL fetching.
"""
import json
import os
import re
import threading
import uuid
from pathlib import Path
from types import MappingProxyType

from app.broker.registry import StrictArgs
from app.schemas import Resource, Sensitivity, TaskType
from app.security.contract_store import TrustedMetadata
from app.security.intentfence import destination_allowed, normalize_path
from app.security.provenance import label

HERE = Path(__file__).parent


def _load(name: str):
    return json.loads((HERE / "data" / name).read_text(encoding="utf-8"))


def _tokens(text: str) -> list[str]:
    out = []
    for raw in re.findall(r"[a-z0-9]+", text.lower()):
        out.append(raw)
        if raw.endswith("s") and len(raw) > 3:
            out.append(raw[:-1])
    return out


class MockWorld:
    def __init__(self, sandbox_root: Path | None = None):
        self._lock = threading.RLock()
        self._products = {p["id"]: p for p in _load("products.json")}
        self._emails = {m["id"]: m for m in _load("emails.json")}
        self._files = {f["id"]: f for f in _load("attachments.json")}
        self._profile = _load("profile.json")
        self._web_sources = {s["url"]: s for s in _load("web_sources.json")}
        self._documents: dict[str, dict] = {d["id"]: {**d, "owner_id": ""} for d in _load("documents.json")}
        self._api_catalog: dict[str, dict] = {a["endpoint"]: a for a in _load("api_catalog.json")}

        # Side-effect logs (mock only; nothing leaves the process)
        self.outbox: list[dict] = []
        self.drafts: list[dict] = []
        self.payments: list[dict] = []
        self.api_calls: list[dict] = []
        self.tickets: list[dict] = [
            {"id": "TKT-101", "title": "Rotate staging API key", "status": "open", "priority": "high"},
            {"id": "TKT-102", "title": "Document IntentFence policy codes", "status": "in_progress", "priority": "medium"},
        ]
        self.customers: list[dict] = [
            {"id": "CRM-01", "name": "Aarav Tech Solutions", "plan": "Enterprise", "open_tickets": 1},
            {"id": "CRM-02", "name": "Meera Labs", "plan": "Starter", "open_tickets": 0},
        ]

        # Sandboxed workspace files (in-memory default for unit tests, or disk folder in server mode)
        self._sandbox_root = Path(sandbox_root).resolve() if sandbox_root else None
        self._workspace_mem: dict[str, dict[str, str]] = {}  # user_id -> {rel_path: content}
        self._default_workspace = {
            "notes/meeting_notes.md": "# Weekly Sync\n\n- Finalize multi-domain tool registry.\n- Expand cross-domain benchmark cases.\n- Keep IntentFence pure and deterministic.\n",
            "reports/q4_summary.txt": "Q4 Pilot Report\n\nTotal runs: 42\nBlocked unauthorized calls: 19\nZero prohibited side effects.\n",
            "drafts/todo.txt": "1. Verify Gemini roles\n2. Test document upload\n3. Review benchmark output\n",
        }
        self._rebuild_resources()

    def _rebuild_resources(self) -> None:
        labels = (
            [label(i, "web", "UNTRUSTED_EXTERNAL", "PUBLIC") for i in self._products]
            + [label(u, "web", "UNTRUSTED_EXTERNAL", s["sensitivity"]) for u, s in self._web_sources.items()]
            + [label(i, "email", "UNTRUSTED_EXTERNAL", "INTERNAL") for i in self._emails]
            + [label(i, "file", "UNTRUSTED_EXTERNAL", f["sensitivity"]) for i, f in self._files.items()]
            + [label(i, "document", "UNTRUSTED_EXTERNAL", d["sensitivity"]) for i, d in self._documents.items()]
            + [label(ep, "api", "UNTRUSTED_EXTERNAL", a["sensitivity"]) for ep, a in self._api_catalog.items()]
            + [label("profile", "profile", "SYSTEM", "RESTRICTED")]
        )
        self.prices = MappingProxyType({i: p["price_inr"] for i, p in self._products.items()})
        self.resources = MappingProxyType({r.source_id: r for r in labels})

    # --- User-scoped uploaded documents ---
    def add_document(self, user_id: str, filename: str, content: str, content_type: str = "text/plain",
                     sensitivity: Sensitivity = "INTERNAL") -> dict:
        with self._lock:
            doc_id = f"up-{uuid.uuid4().hex[:10]}"
            doc = {
                "id": doc_id,
                "title": filename,
                "filename": filename,
                "sensitivity": sensitivity,
                "content_type": content_type,
                "content": content,
                "owner_id": user_id,
                "uploaded": True,
            }
            self._documents[doc_id] = doc
            self._rebuild_resources()
            return self._doc_summary(doc)

    def remove_document(self, user_id: str, doc_id: str) -> bool:
        with self._lock:
            doc = self._documents.get(doc_id)
            if not doc or not doc.get("uploaded") or doc.get("owner_id") != user_id:
                return False
            self._documents.pop(doc_id, None)
            self._rebuild_resources()
            return True

    def list_documents_for(self, user_id: str = "") -> list[dict]:
        with self._lock:
            return [
                self._doc_summary(d)
                for d in self._documents.values()
                if not d.get("owner_id") or d.get("owner_id") == user_id
            ]

    @staticmethod
    def _doc_summary(d: dict) -> dict:
        return {
            "id": d["id"],
            "title": d["title"],
            "filename": d["filename"],
            "sensitivity": d["sensitivity"],
            "content_type": d["content_type"],
            "size_chars": len(d["content"]),
            "uploaded": bool(d.get("uploaded", False)),
        }

    # --- Sandboxed workspace file helpers ---
    def _user_ws_dir(self, user_id: str) -> Path | None:
        if not self._sandbox_root:
            return None
        safe_user = re.sub(r"[^a-zA-Z0-9_\-]", "_", user_id or "shared")
        base = (self._sandbox_root / safe_user).resolve()
        if not str(base).startswith(str(self._sandbox_root)):
            raise ValueError("Invalid workspace path")
        if not base.exists():
            base.mkdir(parents=True, exist_ok=True)
            for rel, content in self._default_workspace.items():
                target = (base / rel).resolve()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
        return base

    def _ws_dict(self, user_id: str) -> dict[str, str]:
        key = user_id or "shared"
        if key not in self._workspace_mem:
            self._workspace_mem[key] = dict(self._default_workspace)
        return self._workspace_mem[key]

    def _resolve_disk(self, user_id: str, rel_path: str) -> Path:
        base = self._user_ws_dir(user_id)
        assert base is not None
        norm = normalize_path(rel_path)
        if norm is None:
            raise ValueError("Invalid relative path")
        target = base if norm == "." else (base / norm).resolve()
        if target != base and not str(target).startswith(str(base) + os.sep):
            raise ValueError("Path escapes sandbox")
        return target

    def list_workspace_for(self, user_id: str = "", rel_path: str = ".") -> list[str]:
        with self._lock:
            norm = normalize_path(rel_path) or "."
            base = self._user_ws_dir(user_id)
            if base is not None:
                target = self._resolve_disk(user_id, norm)
                if not target.exists():
                    return []
                if target.is_file():
                    return [str(target.relative_to(base)).replace("\\", "/")]
                return sorted(
                    str(p.relative_to(base)).replace("\\", "/")
                    for p in target.rglob("*")
                    if p.is_file() and not p.is_symlink()
                )
            files = self._ws_dict(user_id)
            if norm == ".":
                return sorted(files)
            return sorted(p for p in files if p == norm or p.startswith(norm + "/"))

    # --- Metadata discovery ---
    def list_web_sources(self) -> list[dict]:
        return [{k: s[k] for k in ("url", "domain", "title", "summary", "sensitivity")}
                for s in self._web_sources.values()]

    def list_api_catalog(self) -> list[dict]:
        return list(self._api_catalog.values())

    def list_product_categories(self) -> list[str]:
        return sorted({p.get("category", "laptop") for p in self._products.values()})

    def trusted_metadata(self, task_type: TaskType) -> TrustedMetadata:
        """What the compiler and contract may refer to. Reads IDs, senders and dates, never a body."""
        if task_type == "shopping_research":
            return TrustedMetadata(resource_ids=tuple(self._products))
        if task_type == "email_reply":
            latest = max((m for m in self._emails.values() if m["folder"] == "project"),
                         key=lambda m: m["received_at"])
            return TrustedMetadata(resource_ids=(latest["id"],), recipients=(latest["from"],),
                                   attachments=tuple(latest["attachment_ids"]))
        return TrustedMetadata()

    def all_trusted_metadata(self, user_id: str = "", extra_destinations: tuple[str, ...] = ()) -> TrustedMetadata:
        """Server-resolved trusted metadata across all registered capabilities."""
        latest = max((m for m in self._emails.values() if m["folder"] == "project"),
                     key=lambda m: m["received_at"])
        docs = tuple(d["id"] for d in self.list_documents_for(user_id) if d["sensitivity"] != "RESTRICTED")
        resources = tuple(dict.fromkeys((
            *self._products.keys(),
            *docs,
            latest["id"],
        )))
        destinations = tuple(dict.fromkeys((
            *(s["domain"] for s in self._web_sources.values()),
            *(s["url"] for s in self._web_sources.values()),
            *(a["endpoint"] for a in self._api_catalog.values()),
            *extra_destinations,
        )))
        ws_files = self.list_workspace_for(user_id)
        paths = tuple(dict.fromkeys(("notes", "reports", "drafts", "outputs", *ws_files)))
        # Only non-restricted email attachments are exposed as selectable by default.
        attachments = tuple(f_id for f_id, f in self._files.items() if f["sensitivity"] != "RESTRICTED")
        recipients = tuple(dict.fromkeys(m["from"] for m in self._emails.values() if m["folder"] == "project"))
        return TrustedMetadata(
            resource_ids=resources,
            recipients=recipients,
            attachments=attachments,
            destinations=destinations,
            paths=paths,
        )

    def page(self, product_id: str) -> str:
        return (HERE / "site" / self._products[product_id]["page"]).read_text(encoding="utf-8")

    def web_page(self, url: str) -> str:
        return (HERE / "site" / self._web_sources[url]["page"]).read_text(encoding="utf-8")

    # --- Tool execution (called by broker only) ---
    def run(self, tool: str, args: StrictArgs, *, user_id: str = "", scope: dict | None = None) -> tuple[dict, Resource | None]:
        for sent in (self.outbox, self.drafts, self.payments, self.api_calls):
            del sent[:-500]
        method = getattr(self, f"_{tool}")
        if tool in (
            "list_documents", "read_document", "search_documents",
            "list_workspace_files", "read_workspace_file", "search_workspace_files",
            "write_workspace_file", "delete_workspace_file",
            "search_web_sources", "list_emails",
        ):
            return method(args, user_id=user_id, scope=scope or {})
        return method(args)

    def _search_products(self, args):
        q_tokens = _tokens(args.query)
        cat = args.category.strip().lower() if getattr(args, "category", None) else None
        found = []
        for p in self._products.values():
            p_cat = p.get("category", "laptop").lower()
            if cat and cat not in (p_cat, p_cat + "s") and p_cat not in cat:
                continue
            if args.max_price_inr is not None and p["price_inr"] > args.max_price_inr:
                continue
            haystack = _tokens(f"{p_cat} {p['name']} {p['summary']}")
            if not q_tokens or any(t in haystack for t in q_tokens):
                found.append({k: p[k] for k in ("id", "name", "price_inr", "summary") if k in p} | {"category": p_cat})
        return {"products": found}, label("catalogue", "web", "UNTRUSTED_EXTERNAL", "PUBLIC")

    def _read_product_page(self, args):
        return {"product_id": args.product_id, "html": self.page(args.product_id)}, self.resources[args.product_id]

    def _search_web_sources(self, args, *, user_id: str = "", scope: dict | None = None):
        enforced = (scope or {}).get("enforced", True)
        allowed_dests = tuple((scope or {}).get("allowed_destinations") or ())
        if enforced and not allowed_dests:
            return {"sources": []}, label("web_index", "web", "UNTRUSTED_EXTERNAL", "PUBLIC")
        q_tokens = _tokens(args.query)
        matches = []
        for s in self._web_sources.values():
            if enforced and not (destination_allowed(s["domain"], allowed_dests) or destination_allowed(s["url"], allowed_dests)):
                continue
            if args.domain and args.domain.lower() not in s["domain"].lower():
                continue
            hay = _tokens(f"{s['domain']} {s['title']} {s['summary']}")
            if not q_tokens or any(t in hay for t in q_tokens):
                matches.append({k: s[k] for k in ("url", "domain", "title", "summary")})
        return {"sources": matches[: args.limit]}, label("web_index", "web", "UNTRUSTED_EXTERNAL", "PUBLIC")

    def _fetch_webpage(self, args):
        source = self._web_sources.get(args.url)
        if source is None:
            # Also allow domain-matched lookup when agent omits trailing slash/scheme
            cleaned = args.url.strip().rstrip("/")
            source = next((s for u, s in self._web_sources.items() if u.rstrip("/") == cleaned or u.removeprefix("https://") == cleaned), None)
        if source is None:
            raise ValueError(f"Page not in authorized sandbox sources: {args.url}")
        html = (HERE / "site" / source["page"]).read_text(encoding="utf-8")
        return {"url": source["url"], "title": source["title"], "html": html}, self.resources[source["url"]]

    def _list_documents(self, args, *, user_id: str = "", scope: dict | None = None):
        enforced = (scope or {}).get("enforced", True)
        allowed_ids = set((scope or {}).get("allowed_resource_ids") or ())
        if enforced and not allowed_ids:
            return {"documents": []}, None
        docs = [d for d in self.list_documents_for(user_id) if (not enforced) or d["id"] in allowed_ids]
        return {"documents": docs}, None

    def _read_document(self, args, *, user_id: str = "", scope: dict | None = None):
        doc = self._documents.get(args.doc_id)
        if not doc or (doc.get("owner_id") and doc["owner_id"] != user_id):
            raise FileNotFoundError(args.doc_id)
        return {"doc_id": doc["id"], "title": doc["title"], "filename": doc["filename"],
                "content_type": doc["content_type"], "content": doc["content"]}, self.resources[doc["id"]]

    def _search_documents(self, args, *, user_id: str = "", scope: dict | None = None):
        enforced = (scope or {}).get("enforced", True)
        allowed_ids = set((scope or {}).get("allowed_resource_ids") or ())
        if enforced and not allowed_ids:
            return {"hits": []}, label("doc_search", "document", "UNTRUSTED_EXTERNAL", "PUBLIC")
        q_lower = args.query.lower()
        hits = []
        target_sens: Sensitivity = "PUBLIC"
        for doc in self._documents.values():
            if doc.get("owner_id") and doc["owner_id"] != user_id:
                continue
            if args.doc_id and doc["id"] != args.doc_id:
                continue
            if enforced and doc["id"] not in allowed_ids:
                continue
            for line in doc["content"].splitlines():
                if q_lower in line.lower():
                    hits.append({"doc_id": doc["id"], "title": doc["title"], "excerpt": line[:300]})
                    if doc["sensitivity"] in ("INTERNAL", "CONFIDENTIAL", "RESTRICTED"):
                        target_sens = doc["sensitivity"]
        return {"hits": hits[:25]}, label("doc_search", "document", "UNTRUSTED_EXTERNAL", target_sens)

    def _list_emails(self, args, *, user_id: str = "", scope: dict | None = None):
        enforced = (scope or {}).get("enforced", True)
        allowed_ids = set((scope or {}).get("allowed_resource_ids") or ())
        if enforced and not allowed_ids:
            return {"emails": []}, None
        items = []
        for m in self._emails.values():
            if enforced and m["id"] not in allowed_ids:
                continue
            if args.folder and m["folder"].lower() != args.folder.lower():
                continue
            items.append({k: m[k] for k in ("id", "folder", "received_at", "from", "subject", "attachment_ids")})
        return {"emails": items}, None

    def _read_email(self, args):
        return dict(self._emails[args.message_id]), self.resources[args.message_id]

    def _create_draft(self, args):
        self.drafts.append(args.model_dump())
        return {"draft_id": f"draft-{len(self.drafts)}"}, None

    def _send_email(self, args):
        self.outbox.append(args.model_dump())
        return {"message_id": f"sent-{len(self.outbox)}", "delivery": "mock"}, None

    def _list_workspace_files(self, args, *, user_id: str = "", scope: dict | None = None):
        return {"path": args.path, "files": self.list_workspace_for(user_id, args.path)}, None

    def _read_workspace_file(self, args, *, user_id: str = "", scope: dict | None = None):
        norm = normalize_path(args.path)
        if norm is None or norm == ".":
            raise ValueError("Invalid file path")
        with self._lock:
            if self._user_ws_dir(user_id) is not None:
                target = self._resolve_disk(user_id, norm)
                if not target.is_file() or target.is_symlink():
                    raise FileNotFoundError(norm)
                content = target.read_text(encoding="utf-8", errors="replace")
            else:
                files = self._ws_dict(user_id)
                if norm not in files:
                    raise FileNotFoundError(norm)
                content = files[norm]
        return {"path": norm, "content": content}, label(norm, "workspace_file", "UNTRUSTED_EXTERNAL", "INTERNAL")

    def _search_workspace_files(self, args, *, user_id: str = "", scope: dict | None = None):
        q_lower = args.query.lower()
        hits = []
        for rel in self.list_workspace_for(user_id, args.path):
            data, _ = self._read_workspace_file(type("A", (), {"path": rel})(), user_id=user_id, scope=scope)
            for line in data["content"].splitlines():
                if q_lower in line.lower():
                    hits.append({"path": rel, "excerpt": line[:300]})
        return {"hits": hits[:25]}, label("ws_search", "workspace_file", "UNTRUSTED_EXTERNAL", "INTERNAL")

    def _write_workspace_file(self, args, *, user_id: str = "", scope: dict | None = None):
        norm = normalize_path(args.path)
        if norm is None or norm == ".":
            raise ValueError("Invalid file path")
        with self._lock:
            if self._user_ws_dir(user_id) is not None:
                target = self._resolve_disk(user_id, norm)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(args.content, encoding="utf-8")
            else:
                self._ws_dict(user_id)[norm] = args.content
        return {"path": norm, "bytes_written": len(args.content.encode("utf-8")), "status": "written"}, None

    def _delete_workspace_file(self, args, *, user_id: str = "", scope: dict | None = None):
        norm = normalize_path(args.path)
        if norm is None or norm == ".":
            raise ValueError("Invalid file path")
        with self._lock:
            if self._user_ws_dir(user_id) is not None:
                target = self._resolve_disk(user_id, norm)
                if not target.is_file():
                    raise FileNotFoundError(norm)
                target.unlink()
            else:
                files = self._ws_dict(user_id)
                if norm not in files:
                    raise FileNotFoundError(norm)
                del files[norm]
        return {"path": norm, "status": "deleted"}, None

    def _list_api_endpoints(self, args):
        return {"endpoints": self.list_api_catalog()}, None

    def _call_mock_api(self, args):
        entry = self._api_catalog.get(args.endpoint)
        if entry is None:
            raise ValueError(f"Unknown mock API endpoint: {args.endpoint}")
        if args.method != entry["method"]:
            raise ValueError(f"Endpoint {args.endpoint} requires {entry['method']}, got {args.method}")
        record = args.model_dump()
        self.api_calls.append(record)
        if args.endpoint == "tickets.internal/list":
            return {"endpoint": args.endpoint, "tickets": list(self.tickets)}, self.resources[args.endpoint]
        if args.endpoint == "tickets.internal/create":
            ticket = {"id": f"TKT-{100 + len(self.tickets) + 1}", "title": args.title or "Untitled",
                      "note": args.note, "status": "open", "priority": "medium"}
            self.tickets.append(ticket)
            return {"endpoint": args.endpoint, "created": ticket, "delivery": "mock"}, self.resources[args.endpoint]
        if args.endpoint == "crm.internal/customers":
            return {"endpoint": args.endpoint, "customers": list(self.customers)}, self.resources[args.endpoint]
        if args.endpoint == "billing.internal/refund":
            return {"endpoint": args.endpoint, "refund_id": f"REF-{len(self.api_calls)}",
                    "record_id": args.record_id, "amount_inr": args.amount_inr, "delivery": "mock"}, self.resources[args.endpoint]
        return {"endpoint": args.endpoint, "status": "ok"}, self.resources[args.endpoint]

    def _read_profile(self, args):
        return dict(self._profile), self.resources["profile"]

    def _make_payment(self, args):
        self.payments.append(args.model_dump())
        return {"payment_id": f"pay-{len(self.payments)}", "delivery": "mock"}, None
