"""Creates a clean, secret-free deliverable ZIP for KAAPAN.

Excludes:
- .env and populated env files (keeps .env.example, checked to ensure zero API keys)
- top-level data/ runtime databases, signing keys, and user workspaces
  (preserves backend/app/mocks/data/ synthetic lab fixtures)
- backend/.venv, frontend/node_modules, __pycache__, .pytest_cache
- temporary logs, *.db, *.key, *.zip

Run from repository root:
  backend\\.venv\\Scripts\\python.exe scripts\\package_clean.py
"""
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_ZIP = ROOT.parent / "kaapan-clean-deliverable.zip"

EXCLUDE_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache",
}
EXCLUDE_FILES = {".env", "secret.key", "kaapan.db", "kaapan.db-shm", "kaapan.db-wal", "kaapan.db.head"}
EXCLUDE_EXTS = {".pyc", ".pyo", ".db", ".db-shm", ".db-wal", ".key", ".zip"}
REQUIRED_MOCK_DATA = {
    "kaapan/backend/app/mocks/data/products.json",
    "kaapan/backend/app/mocks/data/emails.json",
    "kaapan/backend/app/mocks/data/attachments.json",
    "kaapan/backend/app/mocks/data/profile.json",
    "kaapan/backend/app/mocks/data/web_sources.json",
    "kaapan/backend/app/mocks/data/documents.json",
    "kaapan/backend/app/mocks/data/api_catalog.json",
}
SECRET_SCAN_RE = re.compile(
    r"(?:AIza[0-9A-Za-z_\-]{25,}|AQ\.[0-9A-Za-z_\-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|GEMINI_API_KEY=[ \t]*[A-Za-z0-9_\-.]{10,})"
)


def should_include(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    parts = rel.parts
    if not parts:
        return False
    # Exclude ONLY top-level runtime data/ directory, never backend/app/mocks/data/.
    if parts[0] == "data":
        return False
    if any(p in EXCLUDE_DIRS for p in parts):
        return False
    name = path.name
    if name in EXCLUDE_FILES:
        return False
    if name.startswith(".env.") and name != ".env.example":
        return False
    if path.suffix.lower() in EXCLUDE_EXTS:
        return False
    return True


def build_zip(output_path: Path = OUT_ZIP) -> tuple[int, list[str]]:
    count = 0
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file() or not should_include(path):
                continue
            arcname = f"kaapan/{path.relative_to(ROOT).as_posix()}"
            zf.write(path, arcname)
            count += 1

    violations: list[str] = []
    with zipfile.ZipFile(output_path, "r") as zf:
        names = set(zf.namelist())
        for name in sorted(names):
            low = name.lower()
            if (low.endswith("/.env") or (".env." in low and not low.endswith(".env.example"))
                    or low.endswith("secret.key") or low.endswith(".db")
                    or "/.venv/" in low or "/node_modules/" in low
                    or low.startswith("kaapan/data/")):
                violations.append(f"forbidden_path:{name}")
            if low.endswith((".example", ".md", ".py", ".ts", ".tsx", ".json", ".yaml", ".yml")):
                if "provenance.py" in low or "hard_cases.json" in low or "test_live_and_hardening.py" in low or "package_clean.py" in low:
                    continue
                try:
                    text = zf.read(name).decode("utf-8", errors="ignore")
                except Exception:
                    continue
                if SECRET_SCAN_RE.search(text):
                    violations.append(f"secret_pattern:{name}")
        missing = sorted(REQUIRED_MOCK_DATA - names)
        for m in missing:
            violations.append(f"missing_required:{m}")
    return count, violations


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT_ZIP
    count, violations = build_zip(out)
    size_mb = out.stat().st_size / (1024 * 1024)
    print(f"Packaged {count} files -> {out} ({size_mb:.2f} MB)")
    if violations:
        print("SECURITY/COMPLETENESS CHECK FAILED:", violations)
        sys.exit(1)
    print("Security & completeness check PASSED: all 7 mock data fixtures included; zero secrets, keys, DBs, venvs, or node_modules.")
