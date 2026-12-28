import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import type { FinalAnswerData } from "../types";

/** The server already sanitized this. Markdown images/links/HTML stay disabled; only broker-verified live URLs render as clickable citations. */
export function FinalAnswer({ data }: { data: FinalAnswerData }) {
  const sources = (data.verified_sources ?? []).filter(
    (s) => s.provenance === "live" && /^https?:\/\//i.test(s.url),
  );
  return (
    <section className="panel space-y-3" aria-labelledby="answer">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="answer">The agent's answer</h2>
        {data.resilient_recovery?.recovered && (
          <span className="tag tag-allow !py-0.5 !text-xs">
            Resilient recovery: {data.resilient_recovery.blocked_count} blocked, task completed
          </span>
        )}
      </div>
      <div className="prose-answer">
        <Markdown remarkPlugins={[remarkGfm]} skipHtml
          components={{ img: () => null, a: ({ children }) => <span>{children}</span> }}>{data.markdown}</Markdown>
      </div>
      {sources.length > 0 && (
        <div className="border-t border-line pt-3 space-y-1.5" aria-labelledby="verified-citations">
          <h3 id="verified-citations" className="text-sm font-semibold">Verified live sources ({sources.length})</h3>
          <p className="text-xs text-muted">Links below were actually retrieved or returned by authorized live tools in this run.</p>
          <ul className="space-y-1 text-sm">
            {sources.map((s) => (
              <li key={s.url} className="flex flex-wrap items-baseline gap-x-2">
                <a className="link font-semibold break-all" href={s.url} target="_blank" rel="noopener noreferrer">{s.title || s.domain || s.url}</a>
                {s.domain && <span className="data text-xs text-muted">{s.domain}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {data.removed.length > 0 && <p className="note note-ask">Removed for safety: {data.removed.join(", ")}.</p>}
    </section>
  );
}
