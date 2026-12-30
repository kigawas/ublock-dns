import allowData from "../dist/allow.bin";
import blockData from "../dist/block.bin";
import cnameAllowData from "../dist/cname-allow.bin";
import { appleProfile } from "./apple-profile.ts";
import { blockingRule, findDomain } from "./blocklist.ts";
import {
  blockedResponse,
  cnameTargets,
  makeQuery,
  parseQuery,
  type Query,
  servfail,
} from "./dns.ts";

const lists = {
  block: new Uint8Array(blockData),
  allow: new Uint8Array(allowData),
};
const cnameAllow = new Uint8Array(cnameAllowData);

const DNS_MESSAGE = "application/dns-message";
const MAX_QUERY = 4096;
const notFound = () => new Response("Not found\n", { status: 404 });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const [, token, route, ...rest] = url.pathname.split("/");

    // The token in the path is what keeps this resolver private. No token, no service.
    if (!env.DNS_TOKEN || !sameText(token, env.DNS_TOKEN) || rest.length)
      return notFound();

    if (route === "dns-query") return resolve(request, url, env);
    if (request.method !== "GET") return notFound();
    if (route === "check") return check(url, env);
    if (route === "apple.mobileconfig")
      return appleProfile(`${url.origin}/${token}/dns-query`, url.hostname);
    return notFound();
  },
} satisfies ExportedHandler<Env>;

async function resolve(
  request: Request,
  url: URL,
  env: Env,
): Promise<Response> {
  let query: Uint8Array;
  let q: Query;
  try {
    query = await readQuery(request, url);
    q = parseQuery(query);
  } catch {
    return new Response("Bad DNS query\n", { status: 400 });
  }

  if (blockingRule(lists, q.name)) return dnsReply(blockedResponse(query, q));

  let answer: Uint8Array;
  try {
    answer = await askUpstream(query, env);
  } catch (err) {
    console.error(String(err)); // Never log the queried name.
    return dnsReply(servfail(query, q));
  }
  return dnsReply(
    blockedAlias(answer, q.name, env) ? blockedResponse(query, q) : answer,
  );
}

async function askUpstream(query: Uint8Array, env: Env): Promise<Uint8Array> {
  const res = await fetch(env.UPSTREAM, {
    method: "POST",
    headers: { "content-type": DNS_MESSAGE, accept: DNS_MESSAGE },
    body: query,
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(`upstream HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

/** The blocked host that `name` is a CNAME alias of, or '' if none or if `name` is exempt. */
function blockedAlias(answer: Uint8Array, name: string, env: Env): string {
  if (env.BLOCK_CNAME === "off" || findDomain(cnameAllow, name)) return "";
  try {
    return (
      cnameTargets(answer).find((target) => blockingRule(lists, target)) ?? ""
    );
  } catch {
    return ""; // Not parseable by us; let the device judge it.
  }
}

/** Reads an RFC 8484 query: the POST body, or base64url in `?dns=`. */
async function readQuery(request: Request, url: URL): Promise<Uint8Array> {
  let bytes: Uint8Array;
  if (request.method === "POST") {
    bytes = new Uint8Array(await request.arrayBuffer());
  } else if (request.method === "GET") {
    const text = (url.searchParams.get("dns") ?? "")
      .replaceAll("-", "+")
      .replaceAll("_", "/");
    bytes = Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  } else {
    throw new RangeError("method");
  }
  if (bytes.length > MAX_QUERY) throw new RangeError("query too large");
  return bytes;
}

/** `/<token>/check?name=example.com` explains whether and why a name is blocked. */
async function check(url: URL, env: Env): Promise<Response> {
  const name = (url.searchParams.get("name") ?? "")
    .trim()
    .toLowerCase()
    .replace(/\.$/, "");
  if (!/^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+$/.test(name))
    return new Response("Use ?name=example.com\n", { status: 400 });

  let rule = blockingRule(lists, name);
  let alias = "";
  if (!rule) {
    let answer: Uint8Array;
    try {
      answer = await askUpstream(makeQuery(name), env);
    } catch (err) {
      return new Response(`Could not reach the upstream resolver: ${err}\n`, {
        status: 502,
      });
    }
    alias = blockedAlias(answer, name, env);
    rule = alias && blockingRule(lists, alias);
  }
  const result = {
    name,
    blocked: Boolean(rule),
    rule: rule || null,
    ...(alias && { aliasOf: alias }),
  };
  return Response.json(result, { headers: { "cache-control": "no-store" } });
}

const dnsReply = (body: Uint8Array) =>
  new Response(body, {
    headers: { "content-type": DNS_MESSAGE, "cache-control": "no-store" },
  });

/** Compares without revealing, through timing, how much of the token was right. */
function sameText(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const [x, y] = [encoder.encode(a), encoder.encode(b)];
  return x.byteLength === y.byteLength && crypto.subtle.timingSafeEqual(x, y);
}
