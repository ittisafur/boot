// Worker bindings/secrets/vars used by boot-web. WEB_TOKEN and SESSION_SECRET are secrets.
interface CloudflareEnv {
  ASSETS: Fetcher;
  WEB_TOKEN?: string;
  BOOT_API_URL?: string;
  SESSION_SECRET?: string;
}
