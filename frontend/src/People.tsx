import { useEffect, useState } from "react";
import { api, message } from "./api";
import { Page } from "./components/ui";
import type { User } from "./types";

interface Data {
  users: { id: string; email: string; name: string; role: string; disabled: boolean; two_step: boolean }[];
  invited: { email: string; role: string; expires_at: number }[];
  security_log: { at: number; type: string; email: string; ip: string }[];
}
const EVENTS: Record<string, string> = {
  signed_in: "Signed in", sign_in_failed: "Failed sign-in", owner_created: "Owner account created", invited: "Invited",
  invite_accepted: "Joined", reset_link_made: "Reset link made", password_reset: "Password reset", password_changed: "Password changed",
  two_step_on: "Two-step turned on", two_step_off: "Two-step turned off", stopped_everything: "Stopped all agents", disabled: "Access removed", enabled: "Access restored", account_deleted: "Account deleted",
};

export function People({ user }: { user: User }) {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [made, setMade] = useState<{ link: string; valid: string; email: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const load = () => api<Data>("/people").then(setData);
  const act = async (work: () => Promise<unknown>) => {
    setError(null);
    try { await work(); await load(); } catch (e) { setError(message(e)); }
  };
  const makeLink = (path: string, body: { email: string }) => act(async () => {
    setMade({ ...(await api<{ link: string; valid: string }>(path, body)), email: body.email });
    setCopied(false);
  });
  useEffect(() => { act(async () => {}); }, []);
  return (
    <Page title="People" lead="Invite people and manage their access. You can't see their tasks, and they can't see yours.">
      <form className="panel flex flex-wrap items-end gap-4" onSubmit={(e) => {
        e.preventDefault();
        const form = e.currentTarget;
        makeLink("/people/invite", Object.fromEntries(new FormData(form)) as { email: string }).then(() => form.reset());
      }}>
        <label className="min-w-60 flex-1"><span className="mb-1 block font-semibold">Invite by email</span><input className="field" name="email" type="email" required /></label>
        <label><span className="mb-1 block font-semibold">Role</span>
          <select name="role" className="field"><option value="member">Member</option><option value="owner">Owner</option></select></label>
        <button className="btn btn-main">Make invite link</button>
      </form>
      {error && <p role="alert" className="note note-block">{error}</p>}
      {made && <div role="status" className="note note-ask space-y-2">
        <p><strong>Send this link to {made.email} yourself.</strong> KAAPAN doesn't send email. It works once, for {made.valid}, and is shown only now.</p>
        <p className="data">{made.link}</p>
        <button className="btn btn-sm" onClick={() => navigator.clipboard.writeText(made.link).then(() => setCopied(true))}>{copied ? "Copied" : "Copy link"}</button>
      </div>}
      {data && <>
        <section className="panel overflow-x-auto" aria-label="Accounts"><table className="table min-w-[44rem]">
          <thead><tr><th scope="col">Name</th><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Two-step</th><th scope="col">Actions</th></tr></thead>
          <tbody>
            {data.users.map((u) => <tr key={u.id} className={u.disabled ? "opacity-60" : ""}>
              <th scope="row" className="font-semibold">{u.name}{u.id === user.id && " (you)"}{u.disabled && ", no access"}</th><td>{u.email}</td><td className="capitalize">{u.role}</td><td>{u.two_step ? "On" : "Off"}</td>
              <td className="flex flex-wrap gap-4">
                <button className="link" onClick={() => makeLink("/people/reset-link", { email: u.email })}>Reset password</button>
                {u.id !== user.id && <button className="link" onClick={() => act(() => api(`/people/${u.id}/disabled`, { disabled: !u.disabled }))}>{u.disabled ? "Restore access" : "Remove access"}</button>}
              </td></tr>)}
            {data.invited.map((i) => <tr key={i.email}><th scope="row" className="font-normal text-muted">Invited</th><td>{i.email}</td><td className="capitalize">{i.role}</td><td></td>
              <td><button className="link" onClick={() => act(() => api("/people/cancel-invite", { email: i.email }))}>Cancel invite</button></td></tr>)}
          </tbody></table></section>
        <section className="panel" aria-labelledby="log"><h2 id="log" className="mb-3">Security log</h2>
          <p className="mb-3 text-muted">The latest 100 account events. Repeated failed sign-ins from an unknown address are worth a look.</p>
          <div className="max-h-96 overflow-auto"><table className="table min-w-[36rem]"><thead><tr><th scope="col">When</th><th scope="col">What</th><th scope="col">Account</th><th scope="col">Address</th></tr></thead>
            <tbody>{data.security_log.map((e, i) => <tr key={i}><td>{new Date(e.at * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}</td>
              <td className={e.type === "sign_in_failed" ? "text-block" : ""}>{EVENTS[e.type] ?? e.type}</td><td>{e.email}</td><td className="data">{e.ip}</td></tr>)}</tbody></table></div></section>
      </>}
    </Page>
  );
}