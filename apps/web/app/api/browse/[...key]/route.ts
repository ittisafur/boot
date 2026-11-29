import { cookies } from "next/headers";
import { SESSION_COOKIE, verifySession } from "@/lib/session";
import { isValidKey } from "@/lib/browse-crypto";
import { getBrowseBlob } from "@/lib/browse-server";

export const dynamic = "force-dynamic";

export async function GET(req: Request, ctx: { params: Promise<{ key: string[] }> }) {
  if (!(await verifySession((await cookies()).get(SESSION_COOKIE)?.value))) {
    return new Response("unauthorized", { status: 401, headers: { "Cache-Control": "no-store" } });
  }
  const { key: parts } = await ctx.params;
  const key = parts.join("/");
  if (!isValidKey(key) || !(key.startsWith("tabs/") || key.startsWith("history/"))) return new Response("bad key", { status: 400, headers: { "Cache-Control": "no-store" } });
  return getBrowseBlob(key, req.headers.get("range"));
}
