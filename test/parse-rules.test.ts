import assert from "node:assert/strict";
import { test } from "node:test";
import {
  activeLines,
  compile,
  evalCondition,
  type Options,
  type Personal,
  parseLine,
} from "../scripts/parse-rules.ts";

const build = (text: string, options?: Options, mine?: Personal) =>
  compile(
    [...activeLines(text)]
      .map((l) => parseLine(l, options))
      .filter((r) => r?.kind !== undefined),
    mine,
  );

test("keeps rules that target a whole host", () => {
  const { block } = build(
    "||ads.com^\n||evil.com^$doc\n||bad.com^$all,reason=scam\n0.0.0.0 host.net\n127.0.0.1 localhost\nplain.org",
  );
  assert.deepEqual(block, [
    "ads.com",
    "bad.com",
    "evil.com",
    "host.net",
    "plain.org",
  ]);
});

test("skips everything DNS cannot express", () => {
  const lines = [
    "||a.com/ads/",
    "||a.com^$script",
    "||a.com^$domain=b.com",
    "||a.com^$removeparam=x",
    "||a.*^",
    "||1.2.3.4^",
    "/banner/",
    "a.com##.ad",
    "##.ad",
    "###ad",
    "a.com##+js(noop)",
    "||a.com$doc",
    "||a.com^*/x",
    "||a.com^$~script",
    "||com^",
  ];
  for (const line of lines) assert.ok(parseLine(line)?.skip, line);
  for (const line of ["", "! note", "# note", "[Adblock Plus 2.0]"])
    assert.equal(parseLine(line), null, line);
});

test("third-party and popup rules follow their switches", () => {
  const text =
    "||tp.com^$third-party\n||tp2.com^$3p\n||pop.com^$popup\n||both.com^$doc,popup";
  assert.deepEqual(build(text).block, [
    "both.com",
    "pop.com",
    "tp.com",
    "tp2.com",
  ]);
  assert.deepEqual(
    build(text, { thirdPartyRules: false, popupRules: false }).block,
    ["both.com"],
  );
});

test("badfilter cancels only the matching rule, across option spellings", () => {
  assert.deepEqual(
    build(
      "||a.com^$third-party\n||a.com^$3p,badfilter\n||b.com^\n||b.com^$3p,badfilter",
    ).block,
    ["b.com"],
  );
});

test("precedence: important block > exception > block", () => {
  const r = build(
    "||x.com^\n@@||ok.x.com^\n||deep.ok.x.com^\n||hard.ok.x.com^$important\n||y.com^\n@@||y.com^\n||z.com^$important\n@@||z.com^",
  );
  assert.deepEqual(r, {
    block: ["hard.ok.x.com", "x.com", "z.com"],
    allow: ["ok.x.com"],
    cnameAllow: ["ok.x.com"],
  });
});

test("exceptions limited to certain sites do not unblock a host everywhere", () => {
  assert.deepEqual(build("||x.com^\n@@||x.com^$script,domain=shop.com").block, [
    "x.com",
  ]);
  assert.deepEqual(build("||x.com^\n@@||x.com^$generichide").block, ["x.com"]);
});

test("personal rules beat the lists", () => {
  const mine = {
    allow: ["ok.x.com", "z.com", "alias.shop.com"],
    block: ["q.x.com", "new.org"],
  };
  const r = build(
    "||x.com^\n||z.com^$important\n@@||q.x.com^\n@@||player.fm^$cname",
    {},
    mine,
  );
  assert.deepEqual(r, {
    block: ["new.org", "x.com"],
    allow: ["ok.x.com"],
    cnameAllow: ["alias.shop.com", "ok.x.com", "player.fm", "z.com"],
  });
});

test("preprocessor directives, nested", () => {
  assert.equal(evalCondition("(ext_ublock || adguard) && !env_mobile"), true);
  assert.equal(evalCondition("env_safari || (adguard && ext_ublock)"), false);
  const text =
    "!#if env_safari\n||s.com^\n!#if ext_ublock\n||s2.com^\n!#endif\n!#else\n||f.com^\n!#endif\n||all.com^";
  assert.deepEqual(build(text).block, ["all.com", "f.com"]);
});
