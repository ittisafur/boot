import type { MetadataRoute } from "next";

// Colours match the globals.css tokens: --bg (light) for the splash, --accent-ish brand blue for the theme.
export default function manifest(): MetadataRoute.Manifest {
  return {
    id: "/",
    name: "boot sync",
    short_name: "boot",
    description: "Private sync status and OTP tools",
    start_url: "/",
    scope: "/",
    display: "standalone",
    background_color: "#f6f5f1",
    theme_color: "#2b4acb",
    icons: [
      { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
      { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
      { src: "/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
    ],
  };
}
