import type { Decision } from "../types";
import { Icon } from "./Icon";

const LOOK = {
  ALLOW: { icon: "check", word: "Allowed", tag: "tag-allow" },
  BLOCK: { icon: "cross", word: "Blocked", tag: "tag-block" },
  REQUIRE_APPROVAL: { icon: "alert", word: "Asked you", tag: "tag-ask" },
  UNPROTECTED: { icon: "open", word: "Not checked", tag: "tag-plain" },
} as const;

/** Always an icon and a word, so colour is never the only signal. */
export function Stamp({ decision, reason }: { decision: Decision; reason: string }) {
  const look = LOOK[reason === "UNPROTECTED_MODE" ? "UNPROTECTED" : decision];
  return <span className={`tag ${look.tag}`}><Icon name={look.icon} />{look.word}</span>;
}
