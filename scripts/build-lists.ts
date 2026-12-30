// Downloads the lists in lists.json and writes dist/block.bin, dist/allow.bin and
// dist/cname-allow.bin. Any problem aborts the build, so a broken download can never
// replace the blocklist you already have deployed.
//
// The files are plain text. They are named .bin because Vite would import .txt as a
// string, and the Worker searches the raw bytes.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { setDefaultAutoSelectFamilyAttemptTimeout } from "node:net";
import {
  activeLines,
  compile,
  type Options,
  parseLine,
  type Rule,
  suffixes,
  toDomain,
} from "./parse-rules.ts";

interface Config {
  lists: { name: string; enabled: boolean; url: string }[];
  options: Options;
  minDomains: number;
  neverBlock: string[];
}

// Node gives up on an address that takes over 250 ms to connect. A distant server can need longer.
setDefaultAutoSelectFamilyAttemptTimeout(5000);

const root = new URL("../", import.meta.url);
const config: Config = JSON.parse(
  await readFile(new URL("lists.json", root), "utf8"),
);

async function download(url: string, attempts = 3): Promise<string> {
  for (let i = 1; ; i++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(60_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.text();
    } catch (err) {
      if (i === attempts)
        throw new Error(`Could not download ${url}`, { cause: err });
      await new Promise((r) => setTimeout(r, 2000 * i));
    }
  }
}

/** Loads a list and the sublists it pulls in with `!#include`. */
async function loadLines(url: string): Promise<string[]> {
  const lines: string[] = [];
  for (const line of activeLines(await download(url))) {
    const include = /^!#include\s+(\S+)/.exec(line);
    if (!include) {
      lines.push(line);
      continue;
    }
    const child = new URL(include[1], url);
    if (child.origin !== new URL(url).origin)
      throw new Error(`${url} includes another site: ${child}`);
    lines.push(...(await loadLines(child.href)));
  }
  return lines;
}

async function readDomains(file: string): Promise<string[]> {
  const text = await readFile(new URL(file, root), "utf8");
  return text
    .split(/\r?\n/)
    .map((l) => l.replace(/#.*/, "").trim())
    .filter(Boolean)
    .map((entry) => {
      const domain = toDomain(entry);
      if (!domain) throw new Error(`${file}: "${entry}" is not a domain`);
      return domain;
    });
}

const enabled = config.lists.filter((l) => l.enabled);
const loaded = await Promise.all(
  enabled.map(async (l) => ({ ...l, lines: await loadLines(l.url) })),
);

const rules: Rule[] = [];
const skipped: Record<string, number> = {};
for (const { name, lines } of loaded) {
  let used = 0;
  for (const line of lines) {
    const rule = parseLine(line, config.options);
    if (rule?.skip !== undefined)
      skipped[rule.skip] = (skipped[rule.skip] ?? 0) + 1;
    else if (rule) {
      rules.push(rule);
      used++;
    }
  }
  if (used === 0)
    throw new Error(`${name} has no usable rules. Has its format changed?`);
  console.log(`${String(used).padStart(7)}  ${name}`);
}

const personal = {
  allow: await readDomains("my-allow.txt"),
  block: await readDomains("my-block.txt"),
};
const result = compile(rules, personal);

if (result.block.length < config.minDomains) {
  throw new Error(
    `Only ${result.block.length} domains (expected at least ${config.minDomains}). Not writing.`,
  );
}
const blocked = new Set(result.block);
for (const host of config.neverBlock) {
  for (const s of suffixes(host)) {
    if (blocked.has(s))
      throw new Error(
        `The lists would block ${host} (rule: ${s}). Not writing.`,
      );
  }
}

await mkdir(new URL("dist/", root), { recursive: true });
const write = (file: string, domains: string[]) =>
  writeFile(
    new URL(`dist/${file}`, root),
    domains.map((d) => `${d}\n`).join(""),
  );
await write("block.bin", result.block);
await write("allow.bin", result.allow);
await write("cname-allow.bin", result.cnameAllow);

console.log(
  `\nBlocking ${result.block.length} domains and everything under them; ${result.allow.length} exceptions.`,
);
console.log("Skipped, because DNS cannot express them:", skipped);
