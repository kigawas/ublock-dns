// Turns uBlock Origin / Adblock Plus / hosts-file syntax into rules DNS can apply.
//
// DNS only ever sees a hostname, so a filter is usable only if it targets a whole
// host. Everything else (URL paths, cosmetic filters, scriptlets, per-site rules)
// is counted and skipped.

import { domainToASCII } from "node:url";

export type Rule = { skip?: undefined } & (
  | { kind: "block"; host: string; key: string; important?: boolean }
  | { kind: "allow"; host: string }
  | { kind: "cname-allow"; host: string }
  | { kind: "cancel"; key: string }
);

/** Why DNS cannot apply a filter. */
export interface Skipped {
  kind?: undefined;
  skip: string;
}

export interface Options {
  thirdPartyRules?: boolean;
  popupRules?: boolean;
}

export interface Personal {
  allow?: string[];
  block?: string[];
}

export interface Compiled {
  block: string[];
  allow: string[];
  cnameAllow: string[];
}

const ALIASES: Record<string, string> = {
  "3p": "third-party",
  "~1p": "third-party",
  "~first-party": "third-party",
  "1p": "~third-party",
  "~3p": "~third-party",
  "first-party": "~third-party",
  doc: "document",
  xhr: "xmlhttprequest",
  css: "stylesheet",
  frame: "subdocument",
  ghide: "generichide",
  ehide: "elemhide",
  shide: "specifichide",
  beacon: "ping",
};

// Options that still leave a rule meaning "block this whole host".
const WHOLE_HOST = new Set(["all", "document", "important", "match-case"]);
// Resource types. An exception for one of these means the host is needed.
const TYPES = new Set([
  "document",
  "subdocument",
  "script",
  "image",
  "stylesheet",
  "xmlhttprequest",
  "font",
  "media",
  "object",
  "other",
  "ping",
  "websocket",
  "third-party",
  "~third-party",
  "important",
  "match-case",
]);

const HOST_RULE = /^(@@)?\|\|([^\s/^$*|:]+)\^(?:\$(.+))?$/;
const HOSTS_LINE = /^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(\S+)/;
const LOCAL = new Set([
  "localhost",
  "localhost.localdomain",
  "local",
  "broadcasthost",
]);

/** Returns a lowercase ASCII hostname, or '' if this is not a usable domain. */
export function toDomain(text: string): string {
  const host = domainToASCII(text.trim().replace(/\.$/, "")).toLowerCase();
  if (host.length > 253 || !host.includes(".") || LOCAL.has(host)) return "";
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(host)) return "";
  return /^[\d.]+$/.test(host) ? "" : host; // DNS is never asked about IP addresses
}

/** Parses one line. Returns null for comments and `{ skip }` for unusable filters. */
export function parseLine(
  line: string,
  options: Options = {},
): Rule | Skipped | null {
  line = line.trim();
  if (
    !line ||
    line.startsWith("!") ||
    line.startsWith("[") ||
    /^#(\s|#*$)/.test(line)
  )
    return null;

  const hostsEntry = HOSTS_LINE.exec(line);
  const bare = hostsEntry
    ? hostsEntry[1]
    : /^[a-z0-9.-]+$/i.test(line)
      ? line
      : "";
  if (bare) {
    const host = toDomain(bare);
    return host ? { kind: "block", host, key: host } : { skip: "not a domain" };
  }

  const match = HOST_RULE.exec(line);
  if (!match)
    return { skip: /#[@?$^]*#/.test(line) ? "cosmetic" : "URL pattern" };

  const host = toDomain(match[2]);
  if (!host) return { skip: "not a domain" };

  const opts = new Set(
    (match[3] ?? "")
      .split(",")
      .map((o) => o.trim())
      .filter((o) => o && !o.startsWith("reason="))
      .map((o) => ALIASES[o] ?? o),
  );
  const isBadfilter = opts.delete("badfilter");
  const key = [host, ...[...opts].sort()].join(",");

  if (match[1]) {
    if (isBadfilter) return { skip: "badfilter for an exception" };
    if (opts.size === 1 && opts.has("cname"))
      return { kind: "cname-allow", host };
    return [...opts].every((o) => TYPES.has(o))
      ? { kind: "allow", host }
      : { skip: "exception for some sites only" };
  }
  if (isBadfilter) return { kind: "cancel", key };

  const important = opts.has("important");
  const thirdParty = opts.delete("third-party");
  const wholePage = opts.has("all") || opts.has("document");
  const popup = opts.delete("popup") && !wholePage;
  if (![...opts].every((o) => WHOLE_HOST.has(o)))
    return { skip: "only some requests or sites" };
  if (thirdParty && options.thirdPartyRules === false)
    return { skip: "third-party rule (off)" };
  if (popup && options.popupRules === false)
    return { skip: "popup rule (off)" };
  return { kind: "block", host, key, important };
}

// uBlock Origin on desktop Firefox, its most capable build.
const ENV = new Set([
  "ext_ublock",
  "env_firefox",
  "cap_html_filtering",
  "cap_user_stylesheet",
  "cap_ipaddress",
]);

/** Evaluates a `!#if` expression such as `(ext_ublock || adguard) && !env_mobile`. */
export function evalCondition(text: string, env = ENV): boolean {
  const tokens: string[] = text.match(/\w+|&&|\|\||[!()]/g) ?? [];
  const or = (): boolean => {
    let v = and();
    while (tokens[0] === "||") {
      tokens.shift();
      v = and() || v;
    }
    return v;
  };
  const and = (): boolean => {
    let v = not();
    while (tokens[0] === "&&") {
      tokens.shift();
      v = not() && v;
    }
    return v;
  };
  const not = (): boolean => {
    const t = tokens.shift();
    if (t === "!") return !not();
    if (t === "(") {
      const v = or();
      tokens.shift();
      return v;
    }
    return t !== undefined && env.has(t);
  };
  return or();
}

/** Resolves `!#if` / `!#else` / `!#endif` and yields the active lines. */
export function* activeLines(text: string): Generator<string, void> {
  const stack: boolean[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("!#if ")) stack.push(evalCondition(line.slice(5)));
    else if (line.startsWith("!#else")) stack.push(!stack.pop());
    else if (line.startsWith("!#endif")) stack.pop();
    else if (stack.every(Boolean)) yield line;
  }
}

/** Yields a domain followed by each of its parents: a.b.com, b.com, com. */
export function* suffixes(host: string): Generator<string, void> {
  yield host;
  for (let i = host.indexOf("."); i !== -1; i = host.indexOf(".", i + 1))
    yield host.slice(i + 1);
}

const isCovered = (host: string, set: Set<string>): boolean => {
  for (const s of suffixes(host)) if (set.has(s)) return true;
  return false;
};

/**
 * Merges parsed rules into sorted `block` and `allow` lists for which one runtime rule
 * is enough: the most specific match wins.
 *
 * uBlock Origin's precedence is important block > exception > block. Personal rules
 * are applied last, so they beat all of those.
 */
export function compile(
  rules: Rule[],
  { allow: myAllow = [], block: myBlock = [] }: Personal = {},
): Compiled {
  const cancelled = new Set(
    rules.filter((r) => r.kind === "cancel").map((r) => r.key),
  );
  const live = rules
    .filter((r) => r.kind === "block")
    .filter((r) => !cancelled.has(r.key));
  const important = new Set(live.filter((r) => r.important).map((r) => r.host));
  let allow = new Set(
    rules
      .filter((r) => r.kind === "allow")
      .map((r) => r.host)
      .filter((h) => !isCovered(h, important)),
  );
  let block = new Set(
    live
      .map((r) => r.host)
      .filter((h) => important.has(h) || !isCovered(h, allow)),
  );

  const mine = { allow: new Set(myAllow), block: new Set(myBlock) };
  block = new Set([...block].filter((h) => !isCovered(h, mine.allow)));
  allow = new Set([...allow].filter((h) => !isCovered(h, mine.block)));
  for (const h of mine.allow) allow.add(h);
  for (const h of mine.block) {
    block.add(h);
    allow.delete(h);
  }

  // Drop entries that change nothing: the nearest listed parent already says the same.
  const parentVerdict = (host: string): "allow" | "block" => {
    for (const s of suffixes(host)) {
      if (s === host) continue;
      if (allow.has(s)) return "allow";
      if (block.has(s)) return "block";
    }
    return "allow";
  };
  const allowed = [...allow].filter((h) => parentVerdict(h) !== "allow");
  const cnameExempt = rules
    .filter((r) => r.kind === "cname-allow")
    .map((r) => r.host);
  return {
    block: [...block].filter((h) => parentVerdict(h) !== "block").sort(),
    allow: allowed.sort(),
    // Names that resolve even if they are an alias of a blocked host.
    cnameAllow: [
      ...new Set([...cnameExempt, ...allowed, ...mine.allow]),
    ].sort(),
  };
}
