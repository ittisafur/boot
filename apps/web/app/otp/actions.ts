"use server";

import { revalidatePath } from "next/cache";
import { unlockOtp } from "@/lib/boot";

export type UnlockState = { ok: boolean; message: string } | null;

export async function unlock(_prev: UnlockState): Promise<UnlockState> {
  const r = await unlockOtp();
  revalidatePath("/otp");
  return r;
}
