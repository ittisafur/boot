"use server";

import { revalidatePath } from "next/cache";
import { cookies } from "next/headers";
import { unlockOtp } from "@/lib/boot";
import { SESSION_COOKIE, verifySession } from "@/lib/session";

export type UnlockState = { ok: boolean; message: string } | null;

export async function unlock(_prev: UnlockState): Promise<UnlockState> {
  // Server actions are public POST endpoints: check the session here, middleware is only an extra layer.
  if (!(await verifySession((await cookies()).get(SESSION_COOKIE)?.value))) return { ok: false, message: "Sign in required." };
  const r = await unlockOtp();
  revalidatePath("/otp");
  return r;
}
