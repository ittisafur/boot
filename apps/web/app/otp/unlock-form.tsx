"use client";

import { useActionState } from "react";
import { unlock, type UnlockState } from "./actions";

export function UnlockForm({ locked }: { locked: boolean }) {
  const [state, action, pending] = useActionState<UnlockState, FormData>(unlock, null);
  return (
    <form action={action} className="unlock">
      <button type="submit" disabled={pending} className={locked ? "primary" : ""}>
        {pending ? "Unlocking..." : "Unlock"}
      </button>
      <p role="status" className={state && !state.ok ? "small bad-text" : "small muted"}>
        {state ? state.message : locked ? "Clears all lockouts and failure counters." : "Nothing is locked right now."}
      </p>
    </form>
  );
}
