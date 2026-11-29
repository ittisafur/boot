import type { Metadata, Viewport } from "next";
import Link from "next/link";
import { cookies } from "next/headers";
import { logout } from "./actions";
import { SESSION_COOKIE, verifySession } from "@/lib/session";
import { PwaRegister } from "./pwa-register";
import "./globals.css";

export const metadata: Metadata = {
  title: "boot sync",
  description: "Private sync status and OTP tools for boot.levantarlabs.com",
  robots: { index: false, follow: false },
  appleWebApp: { capable: true, title: "boot", statusBarStyle: "default" },
  icons: { apple: "/apple-touch-icon.png" },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f6f5f1" },
    { media: "(prefers-color-scheme: dark)", color: "#14161a" },
  ],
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
              <Link href="/tabs">Tabs</Link>
              <Link href="/history">History</Link>
              <Link href="/unlock">Unlock</Link>
              <Link href="/otp">OTP</Link>
              <form action={logout}><button type="submit" className="link">Sign out</button></form>
            </nav>
          )}
        </header>
        <main>{children}</main>
        <PwaRegister />
      </body>
    </html>
  );
}
