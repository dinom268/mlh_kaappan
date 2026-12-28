"""Canonical JSON and the two hashes built on it."""
import hashlib
import json

from app.schemas import IntentContract


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def contract_hash(contract: IntentContract) -> str:
    return sha256_hex(canonical_json(contract.model_dump(mode="json")))


def operation_hash(contract_id: str, tool: str, args: dict) -> str:
    """Binds an approval to one exact operation."""
    return sha256_hex(canonical_json({"contract_id": contract_id, "tool": tool, "args": args}))
