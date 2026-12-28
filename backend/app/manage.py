"""Server tasks. From backend/:  python -m app.manage <command>

  create-owner           create the first account from the terminal
  reset-link EMAIL       one-hour link to set a new password
  two-step-off EMAIL     for someone who lost their phone and recovery codes
  backup FILE            safe copy of the database while the app runs
  verify                 check the signatures of the whole history
  check-gemini           one real call for each Gemini role
"""
import getpass
import sys
from dataclasses import replace

from app.accounts import AccountError, Accounts
from app.config import Settings
from app.db import Database
from app.gemini.client import GeminiClient
from app.gemini.verify import verify_gemini
from app.security.audit import AuditLog
from app.wiring import build_core


def main(args: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    settings = Settings.from_env()
    db = Database(settings.database_path)
    accounts = Accounts(db, settings.secret_key, ledger=AuditLog(db, settings.secret_key).ledger)
    try:
        match args:
            case ["create-owner"]:
                email, name = input("Email: "), input("Name: ")
                password = getpass.getpass("Password (12 characters or more): ")
                if password != getpass.getpass("Again: "):
                    print("The passwords don't match.")
                    return 1
                print(f"Created {accounts.create_owner(email, name, password).email}.")
            case ["reset-link", email]:
                print(f"{settings.public_url}/#reset/{accounts.make_link('reset', email)}")
            case ["two-step-off", email]:
                changed = db.execute("UPDATE users SET totp_on=0, totp_secret=NULL WHERE email=?", (email.lower(),))
                accounts.log("two_step_off", email, "server")
                print("Done." if changed else "No account uses that email.")
            case ["backup", path]:
                db.backup(path)
                print(f"Saved {path}. Keep the secret key separately: two-step sign-in and log checks need it.")
            case ["verify"]:
                audit = AuditLog(db, settings.secret_key)
                result = audit.verify_history()
                print(f"{result['entries']} signed entries checked, {len(result['problems'])} problems.", *result["problems"], sep="\n")
                return 0 if result["intact"] else 1
            case ["check-gemini"]:
                client = GeminiClient(settings.gemini_timeout_seconds)
                if not client.configured:
                    print("No key found. Add GEMINI_API_KEY to .env.")
                    return 1
                results = verify_gemini(client, build_core(replace(settings, database_path=":memory:")))
                for r in results:
                    print(f"{'OK  ' if r['ok'] else 'FAIL'} {r['role']} ({r['model']}, {r['latency_ms']} ms): {r['detail']}")
                return 0 if all(r["ok"] for r in results) else 1
            case _:
                print(__doc__)
                return 2
    except (AccountError, FileExistsError) as e:
        print(getattr(e, "message", "That file already exists."))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
