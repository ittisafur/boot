"use client";

import { useActionState } from "react";
import { login, type LoginState } from "../actions";

export function LoginForm() {
  const [state, action, pending] = useActionState<LoginState, FormData>(login, null);
  return (
    <form action={action} method="post" className="login">
      <label>
        Password
        <input name="password" type="password" autoComplete="current-password" required maxLength={256} />
      </label>
      <label>
        Authenticator code or backup phrase
        <input name="code" type="text" autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} required maxLength={100} />
      </label>
      <button type="submit" className="primary" disabled={pending}>{pending ? "Signing in..." : "Sign in"}</button>
      {state?.error && <p role="alert" className="small bad-text">{state.error}</p>}
    </form>
  );
}
