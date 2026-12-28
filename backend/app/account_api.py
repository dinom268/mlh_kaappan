"""Sign-in, account and people endpoints."""
import hmac
import json
from collections.abc import Callable

import segno
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.accounts import AccountError, Accounts, User
from app.config import Settings
from app.wiring import Core


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


# 200 characters at most: long inputs would only make hashing slower.
Password = SecretStr


class SetupBody(Body):
    token: str = Field(max_length=100)
    email: str = Field(max_length=254)
    name: str = Field(min_length=1, max_length=80)
    password: Password = Field(max_length=200)


class LoginBody(Body):
    email: str = Field(max_length=254)
    password: Password = Field(max_length=200)
    code: str = Field(default="", max_length=20)


class TokenBody(Body):
    token: str = Field(max_length=100)


class LinkBody(TokenBody):
    name: str = Field(default="", max_length=80)
    password: Password = Field(max_length=200)


class ChangeBody(Body):
    current: Password = Field(max_length=200)
    new: Password = Field(max_length=200)


class ConfirmBody(Body):
    password: Password = Field(max_length=200)


class CodeBody(Body):
    code: str = Field(max_length=20)


class InviteBody(Body):
    email: str = Field(max_length=254)
    role: str = Field(default="member", pattern="^(member|owner)$")


class EmailBody(Body):
    email: str = Field(max_length=254)


class DisableBody(Body):
    disabled: bool


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def router(accounts: Accounts, core: Core, settings: Settings, setup_token: str,
           current_user: Callable, owner_only: Callable) -> APIRouter:
    api = APIRouter(prefix="/api")
    cookie = "__Host-kaapan" if settings.https else "kaapan"

    def sign_in(response: Response, request: Request, user: User) -> dict:
        old = request.cookies.get(cookie)
        if old:
            accounts.close_session(old)  # never reuse a session from before sign-in
        response.set_cookie(cookie, accounts.open_session(user), max_age=settings.session_max_days * 86400,
                            httponly=True, secure=settings.https, samesite="strict", path="/")
        return public(user)

    def public(user: User) -> dict:
        return {"user": {"id": user.id, "email": user.email, "name": user.name, "role": user.role, "two_step": user.totp_on}}

    @api.get("/session")
    def session(request: Request):
        user = accounts.user_for(request.cookies.get(cookie))
        return public(user) if user else {"user": None, "setup_needed": accounts.empty()}

    @api.post("/auth/setup")
    def setup(body: SetupBody, request: Request, response: Response):
        if not accounts.empty():
            raise AccountError(409, "SETUP_DONE", "This app is already set up. Sign in instead.")
        if not accounts.failures.hit(f"setup:{client_ip(request)}", 10, 900):
            raise AccountError(429, "TOO_MANY_TRIES", "Too many tries. Wait 15 minutes.")
        if not hmac.compare_digest(body.token.encode(), setup_token.encode()):
            raise AccountError(403, "BAD_SETUP_LINK", "Use the setup link printed in the server's terminal. It changes at every restart.")
        user = accounts.create_owner(body.email, body.name, body.password.get_secret_value())
        accounts.log("owner_created", user.email, client_ip(request))
        return sign_in(response, request, user)

    @api.post("/auth/login")
    def login(body: LoginBody, request: Request, response: Response):
        try:
            user = accounts.sign_in(body.email, body.password.get_secret_value(), body.code, client_ip(request))
        except AccountError as e:
            if e.code != "CODE_NEEDED":
                accounts.log("sign_in_failed", body.email, client_ip(request))
            raise
        accounts.log("signed_in", user.email, client_ip(request))
        return sign_in(response, request, user)

    @api.post("/auth/logout")
    def logout(request: Request, response: Response):
        token = request.cookies.get(cookie)
        if token:
            accounts.close_session(token)
        response.delete_cookie(cookie, path="/", secure=settings.https, httponly=True, samesite="strict")
        return {"ok": True}

    @api.post("/auth/link")
    def link(body: TokenBody, request: Request):
        if not accounts.failures.hit(f"link:{client_ip(request)}", 30, 900):
            raise AccountError(429, "TOO_MANY_TRIES", "Too many tries. Wait 15 minutes.")
        return accounts.link_info(body.token)

    @api.post("/auth/accept")
    def accept(body: LinkBody, request: Request, response: Response):
        kind = accounts.link_info(body.token)["kind"]
        user = accounts.use_link(body.token, body.name, body.password.get_secret_value())
        accounts.log("invite_accepted" if kind == "invite" else "password_reset", user.email, client_ip(request))
        # A reset link must not skip the second step, so the person signs in normally afterwards.
        return sign_in(response, request, user) if kind == "invite" else {"user": None}

    @api.post("/account/password")
    def change_password(body: ChangeBody, request: Request, user: User = Depends(current_user)):
        accounts.change_password(user, body.current.get_secret_value(), body.new.get_secret_value(), request.cookies[cookie])
        accounts.log("password_changed", user.email, client_ip(request))
        return {"ok": True}

    @api.post("/account/sign-out-others")
    def sign_out_others(request: Request, user: User = Depends(current_user)):
        return {"closed": accounts.close_other_sessions(user, request.cookies[cookie])}

    @api.post("/account/two-step/start")
    def two_step_start(body: ConfirmBody, user: User = Depends(current_user)):
        secret = accounts.start_two_step(user, body.password.get_secret_value())
        uri = f"otpauth://totp/KAAPAN:{user.email}?secret={secret}&issuer=KAAPAN"
        return {"secret": secret, "qr": segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#06262d", light="#fff")}

    @api.post("/account/two-step/finish")
    def two_step_finish(body: CodeBody, request: Request, user: User = Depends(current_user)):
        codes = accounts.finish_two_step(user, body.code)
        accounts.log("two_step_on", user.email, client_ip(request))
        return {"recovery_codes": codes}

    @api.post("/account/two-step/stop")
    def two_step_stop(body: ConfirmBody, request: Request, user: User = Depends(current_user)):
        accounts.stop_two_step(user, body.password.get_secret_value())
        accounts.log("two_step_off", user.email, client_ip(request))
        return {"ok": True}

    @api.get("/account/export")
    def export(user: User = Depends(current_user)):
        runs = [{"run_id": r["id"], "started_at": r["created_at"], "events": core.audit.events(r["id"]),
                 "decisions": core.audit.decisions(r["id"]), "log_intact": core.audit.intact(r["id"])}
                for r in core.db.query("SELECT id, created_at FROM runs WHERE user_id=? ORDER BY rowid", (user.id,))]
        return Response(json.dumps({**public(user), "runs": runs}, indent=2, ensure_ascii=False), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="kaapan-export.json"'})

    @api.post("/account/delete")
    def delete(body: ConfirmBody, request: Request, response: Response, user: User = Depends(current_user)):
        accounts.delete_account(user, body.password.get_secret_value())
        accounts.log("account_deleted", user.email, client_ip(request))
        response.delete_cookie(cookie, path="/", secure=settings.https, httponly=True, samesite="strict")
        return {"ok": True}

    @api.get("/people")
    def people(_: User = Depends(owner_only)):
        return {**accounts.people(), "security_log": accounts.security_log()}

    def link_url(kind: str, token: str) -> str:
        # After the #, so it never reaches server logs or other sites.
        return f"{settings.public_url}/#{'join' if kind == 'invite' else 'reset'}/{token}"

    @api.post("/people/invite")
    def invite(body: InviteBody, request: Request, user: User = Depends(owner_only)):
        token = accounts.make_link("invite", body.email, body.role)
        accounts.log("invited", body.email, client_ip(request))
        return {"link": link_url("invite", token), "valid": "7 days"}

    @api.post("/people/cancel-invite")
    def cancel_invite(body: EmailBody, _: User = Depends(owner_only)):
        accounts.cancel_invite(body.email)
        return {"ok": True}

    @api.post("/people/reset-link")
    def reset_link(body: EmailBody, request: Request, _: User = Depends(owner_only)):
        token = accounts.make_link("reset", body.email)
        accounts.log("reset_link_made", body.email, client_ip(request))
        return {"link": link_url("reset", token), "valid": "1 hour"}

    @api.post("/people/{user_id}/disabled")
    def disable(user_id: str, body: DisableBody, request: Request, user: User = Depends(owner_only)):
        email = accounts.set_disabled(user_id, body.disabled)
        accounts.log("disabled" if body.disabled else "enabled", email, client_ip(request))
        return {"ok": True}

    return api
