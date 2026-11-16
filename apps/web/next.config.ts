import type { NextConfig } from "next";
import { initOpenNextCloudflareForDev } from "@opennextjs/cloudflare";

// Lets `next dev` read bindings/secrets from .dev.vars via getCloudflareContext().
initOpenNextCloudflareForDev();

const nextConfig: NextConfig = {
  poweredByHeader: false,
  transpilePackages: ["@boot/api-types"],
};

export default nextConfig;
