import type { Metadata } from "next";
import Link from "next/link";
import { cookies } from "next/headers";
import { logout } from "./actions";
import { SESSION_COOKIE, verifySession } from "@/lib/session";
import "./globals.css";

export const metadata: Metadata = {
  title: "boot sync",
  description: "Private sync status and OTP tools for boot.levantarlabs.com",
  robots: { index: false, follow: false },
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const authed = await verifySession((await cookies()).get(SESSION_COOKIE)?.value);
  return (
    <html lang="en">
      <body>
        <header className="top">
          <Link href="/" className="brand">boot sync</Link>
          {authed && (
            <nav aria-label="Main">
              <Link href="/">Hosts</Link>
              <Link href="/otp">OTP</Link>
              <form action={logout}><button type="submit" className="link">Sign out</button></form>
            </nav>
          )}
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
