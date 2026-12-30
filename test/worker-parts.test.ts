import assert from "node:assert/strict";
import { test } from "node:test";
import packet from "dns-packet"; // An independent DNS implementation to check ours against.
import { blockingRule, findDomain } from "../src/blocklist.ts";
import {
  blockedResponse,
  cnameTargets,
  makeQuery,
  parseQuery,
  servfail,
} from "../src/dns.ts";

const list = (...domains: string[]) =>
  new TextEncoder().encode(
    domains
      .sort()
      .map((d) => `${d}\n`)
      .join(""),
  );
const query = (name: string, type: packet.RecordType, edns = true) =>
  new Uint8Array(
    packet.encode({
      type: "query",
      id: 4242,
      flags: packet.RECURSION_DESIRED,
      questions: [{ type, name }],
      additionals: edns
        ? [{ type: "OPT", name: ".", udpPayloadSize: 1232 } as packet.OptAnswer]
        : [],
    }),
  );

/** A decoded packet as these tests read it. @types/dns-packet leaves out `rcode`. */
interface Decoded extends packet.DecodedPacket {
  rcode: string;
  answers: packet.StringAnswer[];
  authorities: packet.SoaAnswer[];
  additionals: packet.Answer[];
}
const decode = (bytes: Uint8Array) =>
  packet.decode(Buffer.from(bytes)) as Decoded;

test("finds whole domains only", () => {
  const l = list(
    "a.co",
    "a.com",
    "ads.example.com",
    "b-c.net",
    "b.net",
    "zz.org",
  );
  for (const d of [
    "a.co",
    "a.com",
    "ads.example.com",
    "b-c.net",
    "b.net",
    "zz.org",
  ]) {
    assert.equal(findDomain(l, d), d);
    assert.equal(findDomain(l, `x.y.${d}`), d);
    assert.equal(findDomain(l, `not${d}`), "");
  }
  for (const d of [
    "com",
    "example.com",
    "a.c",
    "a.comm",
    "",
    "aa.org",
    "zzz.org",
  ])
    assert.equal(findDomain(l, d), "", d);
  assert.equal(findDomain(new Uint8Array(0), "a.com"), "");
});

test("agrees with a Set on random lists", () => {
  const word = () =>
    Math.random()
      .toString(36)
      .slice(2, 4 + Math.floor(Math.random() * 3));
  const domains = new Set(
    Array.from({ length: 3000 }, () => `${word()}.${word()}`),
  );
  const l = list(...domains);
  for (const d of domains) assert.equal(findDomain(l, d), d);
  for (let i = 0; i < 3000; i++) {
    const d = `${word()}.${word()}`;
    assert.equal(findDomain(l, d) === d, domains.has(d), d);
  }
});

test("the most specific rule wins", () => {
  const lists = {
    block: list("x.com", "hard.ok.x.com"),
    allow: list("ok.x.com"),
  };
  assert.equal(blockingRule(lists, "a.x.com"), "x.com");
  assert.equal(blockingRule(lists, "a.ok.x.com"), "");
  assert.equal(blockingRule(lists, "hard.ok.x.com"), "hard.ok.x.com");
  assert.equal(blockingRule(lists, "y.com"), "");
});

test("blocked answers decode correctly", () => {
  for (const [type, data] of [
    ["A", "0.0.0.0"],
    ["AAAA", "::"],
  ] as const) {
    for (const edns of [true, false]) {
      const bytes = query("Ads.Example.com", type, edns);
      const q = parseQuery(bytes);
      assert.equal(q.name, "ads.example.com");
      const res = decode(blockedResponse(bytes, q));
      assert.deepEqual(
        [res.id, res.type, res.rcode, res.flag_rd, res.flag_ra],
        [4242, "response", "NOERROR", true, true],
      );
      assert.deepEqual(
        [res.answers.length, res.answers[0].data, res.answers[0].ttl],
        [1, data, 600],
      );
      assert.equal(res.answers[0].name, "Ads.Example.com"); // Keeps the client's capitalisation.
      assert.equal(res.additionals.length, edns ? 1 : 0);
    }
  }
  const bytes = query("ads.example.com", "MX");
  const res = decode(blockedResponse(bytes, parseQuery(bytes)));
  assert.deepEqual(
    [
      res.rcode,
      res.answers.length,
      res.authorities[0].type,
      res.authorities[0].data.minimum,
    ],
    ["NOERROR", 0, "SOA", 600],
  );
  assert.equal(decode(servfail(bytes, parseQuery(bytes))).rcode, "SERVFAIL");
});

test("reads CNAME chains, including compressed names", () => {
  const plain = new Uint8Array(
    packet.encode({
      type: "response",
      questions: [{ type: "A", name: "m.shop.com" }],
      answers: [
        { type: "CNAME", name: "m.shop.com", data: "shop.Tracker.net" },
        { type: "CNAME", name: "shop.tracker.net", data: "edge.cdn.net" },
        { type: "A", name: "edge.cdn.net", data: "192.0.2.1" },
      ],
    }),
  );
  assert.deepEqual(cnameTargets(plain), ["shop.tracker.net", "edge.cdn.net"]);
  // m.a.b CNAME t.<pointer to "a.b">
  const compressed = Uint8Array.of(
    0,
    0,
    0x80,
    0,
    0,
    1,
    0,
    1,
    0,
    0,
    0,
    0,
    1,
    109,
    1,
    97,
    1,
    98,
    0,
    0,
    1,
    0,
    1,
    0xc0,
    12,
    0,
    5,
    0,
    1,
    0,
    0,
    0,
    60,
    0,
    4,
    1,
    116,
    0xc0,
    14,
  );
  assert.deepEqual(cnameTargets(compressed), ["t.a.b"]);
});

test("builds queries other implementations can read", () => {
  assert.deepEqual(decode(makeQuery("a.example.com")).questions, [
    { name: "a.example.com", type: "A", class: "IN" },
  ]);
});

test("rejects malformed queries instead of hanging or crashing", () => {
  const good = query("example.com", "A");
  const loop = Uint8Array.of(
    0,
    0,
    1,
    0,
    0,
    1,
    0,
    0,
    0,
    0,
    0,
    0,
    0xc0,
    12,
    0,
    1,
    0,
    1,
  );
  const bad = [
    new Uint8Array(0),
    good.subarray(0, 8),
    good.subarray(0, 20),
    good.subarray(0, 26),
    good.subarray(0, 28),
    loop,
  ];
  for (const bytes of bad) assert.throws(() => parseQuery(bytes), RangeError);
});
