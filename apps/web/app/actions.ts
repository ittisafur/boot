"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { webLogin } from "@/lib/boot";
import { SESSION_COOKIE, cookieOptions, createSession } from "@/lib/session";

export type LoginState = { error: string } | null;

const GENERIC = "Invalid credentials or locked. Check both fields and try again later.";

export async function login(_prev: LoginState, form: FormData): Promise<LoginState> {
  const password = form.get("password");
  const code = form.get("code");
  if (typeof password !== "string" || typeof code !== "string" || !password || !code || password.length > 256 || code.length > 100) {
    return { error: GENERIC };
  }
  const h = await headers();
  const ip = h.get("cf-connecting-ip") ?? h.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";

  const r = await webLogin(password, code.trim(), ip);
  if (r === "unavailable") return { error: "Login is unavailable right now. Try again in a minute." };
  if (r !== "ok") return { error: GENERIC };

  const token = await createSession();
  if (!token) return { error: "Login is unavailable: the server has no session secret configured." };
  (await cookies()).set(SESSION_COOKIE, token, cookieOptions());
  redirect("/");
}

export async function logout() {
  (await cookies()).delete(SESSION_COOKIE);
  redirect("/login");
}
