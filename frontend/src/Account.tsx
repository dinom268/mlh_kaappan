import { useState, type ReactNode } from "react";
import { api, message } from "./api";
import { Field } from "./Gate";
import { Page } from "./components/ui";
import type { User } from "./types";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="panel grid gap-x-10 gap-y-3 md:grid-cols-[14rem_minmax(0,32rem)]"><h2>{title}</h2><div className="space-y-5">{children}</div></section>;
}

function Action({ button, danger, done, onSubmit, children }: {
  button: string; danger?: boolean; done?: string; onSubmit: (d: Record<string, string>) => Promise<void>; children?: ReactNode;
}) {
  const [state, setState] = useState<{ error?: string; ok?: boolean; busy?: boolean }>({});
  return (
    <form className="space-y-4" onSubmit={async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      setState({ busy: true });
      try { await onSubmit(Object.fromEntries(new FormData(form)) as Record<string, string>); form.reset(); setState({ ok: true }); }
      catch (x) { setState({ error: message(x) }); }
    }}>
      {children}
      {state.error && <p role="alert" className="note note-block">{state.error}</p>}
      {state.ok && done && <p role="status" className="note note-allow">{done}</p>}
      <button className={`btn ${danger ? "btn-danger" : ""}`} disabled={state.busy}>{button}</button>
    </form>
  );
}

const Current = ({ name = "password" }: { name?: string }) => <Field label="Current password" name={name} type="password" autoComplete="current-password" maxLength={200} />;

function TwoStep({ user, onUser }: { user: User; onUser: (u: User) => void }) {
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  if (codes) return <div className="note note-ask space-y-3"><p><strong>Two-step sign-in is on. Save these recovery codes now.</strong> Each works once if you lose your phone, and they won't be shown again.</p>
    <ul className="data grid grid-cols-2 gap-1 text-base">{codes.map((c) => <li key={c}>{c}</li>)}</ul>
    <button className="btn btn-sm" onClick={() => { setCodes(null); onUser({ ...user, two_step: true }); }}>I saved them</button></div>;
  if (user.two_step) return <><p>On. Signing in needs a code from your phone.</p>
    <Action button="Turn off" danger onSubmit={async (d) => { await api("/account/two-step/stop", d); onUser({ ...user, two_step: false }); }}><Current /></Action></>;
  if (setup) return <Action key="finish" button="Turn on" onSubmit={async (d) => setCodes((await api<{ recovery_codes: string[] }>("/account/two-step/finish", d)).recovery_codes)}>
    <p>Scan this with an authenticator app, then enter the code it shows.</p>
    <img src={setup.qr} alt="QR code for your authenticator app" className="w-52 rounded-[3px]" />
    <p className="text-muted">Can't scan? Enter this key: <span className="data text-ink">{setup.secret}</span></p>
    <Field label="6-digit code" name="code" autoComplete="one-time-code" inputMode="numeric" maxLength={7} /></Action>;
  return <Action key="start" button="Set up" onSubmit={async (d) => setSetup(await api("/account/two-step/start", d))}><p>Off. Turn it on so a stolen password isn't enough to get in.</p><Current /></Action>;
}

export function Account({ user, retentionDays, onUser, onSignOut }: { user: User; retentionDays: number; onUser: (u: User) => void; onSignOut: () => void }) {
  return (
    <Page title="Your account" lead={`${user.name}, ${user.email}, ${user.role}`} action={<button className="btn" onClick={() => api("/auth/logout", {}).then(onSignOut)}>Sign out</button>}>
      <Section title="Two-step sign-in"><TwoStep user={user} onUser={onUser} /></Section>
      <Section title="Password">
        <Action button="Change password" done="Password changed. Your other devices were signed out." onSubmit={(d) => api("/account/password", d)}>
          <Current name="current" />
          <Field label="New password" name="new" type="password" autoComplete="new-password" minLength={12} maxLength={200} hint="At least 12 characters. A few unrelated words work well." />
        </Action>
      </Section>
      <Section title="Other devices"><Action button="Sign out everywhere else" done="Every other device is signed out." onSubmit={(_) => api("/account/sign-out-others", {})} /></Section>
      <Section title="Your data">
        <p>Your tasks and runs are visible only to you in the app, and are deleted after {retentionDays} days.</p>
        <a className="btn" href="/api/account/export" download>Download everything</a>
      </Section>
      <Section title="Delete account">
        <Action button="Delete my account and data" danger onSubmit={async (d) => { await api("/account/delete", d); onSignOut(); }}>
          <p>This removes your account, tasks, runs and logs at once. It can't be undone.</p><Current />
        </Action>
      </Section>
    </Page>
  );
}
