import { useEffect, useState, type ReactNode } from "react";
import { api, ApiError, message } from "./api";
import { Icon } from "./components/Icon";
import type { Session, User } from "./types";

export function Field({ label, hint, ...input }: { label: string; hint?: string } & React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <label className="block"><span className="mb-1 block font-semibold">{label}</span>
      <input className="field" required {...input} />
      {hint && <span className="mt-1 block text-base text-muted">{hint}</span>}
    </label>
  );
}

const PROMISES = ["You see what an agent may do before it starts", "Anything you didn't allow is blocked, even if the agent is tricked", "You get a signed record of every decision"];

function Frame({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="grid min-h-dvh lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
      <div className="hidden flex-col justify-between bg-rail p-12 text-white lg:flex">
        <p className="text-2xl font-extrabold" style={{ fontStretch: "115%" }}>KAAPAN</p>
        <div className="max-w-md space-y-6"><p className="text-4xl leading-tight font-bold" style={{ fontStretch: "88%" }}>AI agents that only do what you allowed.</p>
          <ul className="space-y-3 text-lg">{PROMISES.map((x) => <li key={x} className="flex gap-3"><Icon name="check" className="mt-1 size-5 text-accent" />{x}</li>)}</ul></div>
        <p className="opacity-80">Demo services only. No real email or payment is ever sent.</p>
      </div>
      <div className="grid place-items-center px-5 py-10"><div className="w-full max-w-md space-y-6"><p className="text-2xl font-extrabold lg:hidden" style={{ fontStretch: "115%" }}>KAAPAN</p><h1>{title}</h1>{children}</div></div>
    </main>
  );
}

function Form({ button, onSubmit, children }: { button: string; onSubmit: (data: Record<string, string>) => Promise<void>; children: ReactNode }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <form className="space-y-5" onSubmit={async (e) => {
      e.preventDefault();
      setBusy(true);
      setError(null);
      try { await onSubmit(Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>); }
      catch (x) { setError(message(x)); }
      setBusy(false);
    }}>
      {children}
      {error && <p role="alert" className="note note-block">{error}</p>}
      <button className="btn btn-main w-full text-lg" disabled={busy}>{busy ? "One moment…" : button}</button>
    </form>
  );
}

const PASSWORD_HINT = "At least 12 characters. A few unrelated words work well.";

export function Gate({ session, link, onUser }: { session: Session; link: { kind: string; token: string } | null; onUser: (u: User) => void }) {
  const [codeNeeded, setCodeNeeded] = useState(false);
  const [info, setInfo] = useState<{ kind: string; email: string } | null>(null);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const opens = link && (link.kind === "join" || link.kind === "reset") ? link : null;
  useEffect(() => {
    if (opens) api<{ kind: string; email: string }>("/auth/link", { token: opens.token }).then(setInfo).catch((e) => setLinkError(message(e)));
  }, [opens?.token]);
  // The token is single-use, but there is no reason to leave it in the address bar.
  const leaveLink = () => { history.replaceState(null, "", "#home"); dispatchEvent(new Event("hashchange")); };

  if (session.setup_needed) return (
    <Frame title="Set up KAAPAN">
      {link?.kind === "setup" ? <>
        <p className="text-lg text-muted">You are creating the owner account. Owners can invite people and reset passwords.</p>
        <Form button="Create owner account" onSubmit={async (d) => { const r = await api<Session>("/auth/setup", { ...d, token: link.token }); leaveLink(); onUser(r.user!); }}>
          <Field label="Your name" name="name" autoComplete="name" maxLength={80} />
          <Field label="Email" name="email" type="email" autoComplete="username" />
          <Field label="Password" name="password" type="password" autoComplete="new-password" minLength={12} maxLength={200} hint={PASSWORD_HINT} />
        </Form></>
        : <p className="text-lg">Open the setup link printed in the terminal where KAAPAN is running. It proves that you run this server.</p>}
    </Frame>
  );
  if (opens) return (
    <Frame title={linkError ? "This link has ended" : info?.kind === "reset" ? "Choose a new password" : "You're invited"}>
      {linkError ? <><p className="text-lg">{linkError}</p><button className="btn" onClick={leaveLink}>Go to sign in</button></> : info && (
        <Form button={info.kind === "reset" ? "Save new password" : "Create account"} onSubmit={async (d) => {
          const r = await api<Session>("/auth/accept", { ...d, token: opens.token });
          leaveLink();
          if (r.user) onUser(r.user); else setNotice("Your new password is saved. Sign in with it.");
        }}>
          <p className="text-lg text-muted">For {info.email}</p>
          <input type="hidden" autoComplete="username" value={info.email} readOnly />
          {info.kind === "invite" && <Field label="Your name" name="name" autoComplete="name" maxLength={80} />}
          <Field label="Password" name="password" type="password" autoComplete="new-password" minLength={12} maxLength={200} hint={PASSWORD_HINT} />
        </Form>)}
    </Frame>
  );
  return (
    <Frame title="Sign in">
      {notice && <p role="status" className="note note-allow">{notice}</p>}
      <Form button="Sign in" onSubmit={async (d) => {
        try { onUser((await api<Session>("/auth/login", d)).user!); }
        catch (e) {
          if (e instanceof ApiError && e.code === "CODE_NEEDED" && !codeNeeded) setCodeNeeded(true);
          else throw e;
        }
      }}>
        <Field label="Email" name="email" type="email" autoComplete="username" />
        <Field label="Password" name="password" type="password" autoComplete="current-password" maxLength={200} />
        {codeNeeded && <Field label="Code" name="code" autoComplete="one-time-code" inputMode="text" autoFocus maxLength={20} hint="From your authenticator app, or a recovery code." />}
      </Form>
      <p className="text-muted">New here, or forgot your password? Ask an owner for a link.</p>
    </Frame>
  );
}
