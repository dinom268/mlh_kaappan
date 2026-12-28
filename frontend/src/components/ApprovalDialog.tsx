import { useEffect, useRef, useState } from "react";
import { api, clock, message, useCountdown } from "../api";

const TITLES: Record<string, string> = {
  send_email: "Send this email?",
  create_draft: "Save this draft?",
  write_workspace_file: "Write this workspace file?",
  delete_workspace_file: "Delete this workspace file?",
  call_mock_api: "Call this mock API endpoint?",
};

export function ApprovalDialog({ request }: { request: any }) {
  const ref = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState(false);
  const left = useCountdown(request.expires_at);
  useEffect(() => { ref.current?.showModal(); }, []);
  const answer = async (approve: boolean) => {
    setSent(true);
    setError(null);
    try { await api(`/approvals/${request.approval_id}`, { approve }); }
    catch (e) { setError(message(e)); setSent(false); }
  };
  const a = request.args ?? {};
  const isMail = request.tool === "send_email" || request.tool === "create_draft";
  const isFile = request.tool === "write_workspace_file" || request.tool === "delete_workspace_file";
  const isApi = request.tool === "call_mock_api";

  return (
    <dialog ref={ref} data-leaving={sent} onCancel={(e) => e.preventDefault()} onClose={() => ref.current?.showModal()} aria-labelledby="approval-title"
      className="m-auto max-h-[90dvh] w-[min(36rem,calc(100vw-2rem))] overflow-auto rounded-2xl bg-panel p-6 text-ink sm:p-7">
      <h2 id="approval-title" tabIndex={-1} autoFocus>{TITLES[request.tool] ?? `Allow ${request.tool}?`}</h2>
      <p className="mt-1 text-muted">The agent is waiting. Your yes covers this exact operation, once.</p>
      <dl className="mt-5 space-y-4">
        {isMail && <>
          <div><dt className="text-base text-muted">To</dt><dd className="font-medium break-words">{a.to?.join(", ")}</dd></div>
          <div><dt className="text-base text-muted">Subject</dt><dd className="break-words">{a.subject}</dd></div>
          <div><dt className="mb-1 text-base text-muted">Message</dt>
            <dd className="max-h-60 overflow-auto rounded-lg bg-well px-4 py-3 break-words whitespace-pre-wrap" tabIndex={0}>{a.body}</dd></div>
          <div><dt className="text-base text-muted">Attachments</dt>
            <dd className="break-words">{request.attachments?.length
              ? request.attachments.map((f: any) => `${f.source_id} (${f.sensitivity.toLowerCase()})`).join(", ") : "None"}</dd></div>
        </>}
        {isFile && <>
          <div><dt className="text-base text-muted">Workspace path</dt><dd className="data font-medium break-words">{a.path}</dd></div>
          {a.content !== undefined && <div><dt className="mb-1 text-base text-muted">Content</dt>
            <dd className="max-h-60 overflow-auto rounded-lg bg-well px-4 py-3 font-mono text-sm break-words whitespace-pre-wrap">{a.content}</dd></div>}
        </>}
        {isApi && <>
          <div><dt className="text-base text-muted">Endpoint</dt><dd className="data font-medium break-words">{a.method} {a.endpoint}</dd></div>
          <div><dt className="mb-1 text-base text-muted">Parameters</dt>
            <dd className="overflow-auto rounded-lg bg-well px-4 py-3 font-mono text-sm">{JSON.stringify(a, null, 2)}</dd></div>
        </>}
        {!isMail && !isFile && !isApi && <div><dt className="mb-1 text-base text-muted">Arguments</dt>
          <dd className="overflow-auto rounded-lg bg-well px-4 py-3 font-mono text-sm">{JSON.stringify(a, null, 2)}</dd></div>}
      </dl>
      <div className="mt-6 flex flex-wrap items-center gap-3">
        <button className="btn btn-main" disabled={sent || !left} onClick={() => answer(true)}>Approve once</button>
        <button className="btn" disabled={sent || !left} onClick={() => answer(false)}>Reject</button>
        <span className="text-base text-muted">{left ? `${clock(left)} left to decide` : "Out of time. The call will be blocked."}</span>
      </div>
      {error && <p role="alert" className="note note-block mt-4">{error}</p>}
    </dialog>
  );
}
