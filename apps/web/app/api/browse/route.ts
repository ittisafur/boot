import { cookies } from "next/headers";
import { SESSION_COOKIE, verifySession } from "@/lib/session";
import { isValidTabsPrefix } from "@/lib/browse-crypto";
import { isValidHistoryPrefix } from "@/lib/history-crypto";
import { listBrowse } from "@/lib/browse-server";

export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  if (!(await verifySession((await cookies()).get(SESSION_COOKIE)?.value))) {
    return new Response("unauthorized", { status: 401, headers: { "Cache-Control": "no-store" } });
  }
  const u = new URL(req.url);
  const prefix = u.searchParams.get("prefix") ?? "tabs/";
  if (!isValidTabsPrefix(prefix) && !isValidHistoryPrefix(prefix)) return new Response("bad prefix", { status: 400, headers: { "Cache-Control": "no-store" } });
  const limit = u.searchParams.get("limit");
  if (limit !== null && !/^\d{1,4}$/.test(limit)) return new Response("bad limit", { status: 400 });
  const cursor = u.searchParams.get("cursor");
  if (cursor !== null && (cursor.length > 2000 || /[\u0000-\u001f]/.test(cursor))) return new Response("bad cursor", { status: 400 });
  return listBrowse(prefix, limit, cursor);
}
