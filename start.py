"""Prepares and starts KAAPAN on Windows, macOS or Linux:  python start.py

The first run creates backend/.venv, installs the pinned packages and copies .env.example to .env.
Later runs start straight away. Uses only the Python standard library.
"""
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
VENV = BACKEND / ".venv"
PYTHON = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def port() -> int:
    """PORT from the environment or .env, as the app reads it."""
    value = os.environ.get("PORT", "")
    if not value and (ROOT / ".env").exists():
        for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("PORT="):
                value = line.split("=", 1)[1].strip()
    return int(value) if value.isdigit() else 8000


def main() -> int:
    if sys.version_info < (3, 11):
        print(f"KAAPAN needs Python 3.11 or newer. This is {sys.version.split()[0]}. Get it from https://www.python.org/downloads/")
        return 1
    if not (ROOT / "frontend" / "dist" / "index.html").exists():
        print("The web page is not built yet. With Node 20.19 or newer, run:  cd frontend && npm ci && npm run build")
        return 1
    with socket.socket() as s:
        s.settimeout(1)
        if s.connect_ex(("127.0.0.1", port())) == 0:
            print(f"Something is already running on port {port()}. If it is KAAPAN, open http://localhost:{port()}. "
                  "Otherwise close it, or set PORT and PUBLIC_URL in .env.")
            return 1
    if not (ROOT / ".env").exists():
        shutil.copy(ROOT / ".env.example", ROOT / ".env")
        print("Created .env. Add your Gemini key there to use live Gemini.")
    if not PYTHON.exists():
        print("First start: preparing a private Python environment...")
        venv.create(VENV, with_pip=True, clear=VENV.exists())
    wanted = hashlib.sha256((BACKEND / "requirements.txt").read_bytes()).hexdigest()
    stamp = VENV / "installed.txt"
    if not stamp.exists() or stamp.read_text() != wanted:
        print("Installing packages. This takes a minute or two and needs internet...")
        if subprocess.call([str(PYTHON), "-m", "pip", "install", "-q", "--disable-pip-version-check", "-r", str(BACKEND / "requirements.txt")]):
            print("The packages could not be installed. Check your internet connection and run this again.")
            return 1
        stamp.write_text(wanted)
    environment = {**os.environ, "PYTHONUTF8": "1", "OPEN_BROWSER": os.environ.get("OPEN_BROWSER", "1")}
    try:
        return subprocess.call([str(PYTHON), "-m", "app.main"], cwd=BACKEND, env=environment)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
