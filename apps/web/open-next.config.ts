import { defineCloudflareConfig } from "@opennextjs/cloudflare";

// No incremental cache: every page is dynamic and reads live data per request.
export default defineCloudflareConfig();
