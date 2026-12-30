import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "ublock-dns",
    entrypoint,
    compatibilityDate: "2026-12-01",
    workersDev: true,
    previewUrls: false,

    // Your DNS history is sensitive: keep request logs off.
    observability: { enabled: false },

    env: {
      // Any DNS-over-HTTPS resolver that accepts RFC 8484 POST requests.
      UPSTREAM: bindings.text<string>("https://cloudflare-dns.com/dns-query"),
      // Also block hosts that are CNAME aliases of a blocked tracker ("on" / "off").
      BLOCK_CNAME: bindings.text<"on" | "off">("on"),
      // The private part of the resolver's address. `cf deploy` fails until it is set.
      DNS_TOKEN: bindings.secret(),
    },
  },
});
