// The small part of the DNS wire format (RFC 1035) this resolver needs.

export const TYPE = { A: 1, CNAME: 5, SOA: 6, AAAA: 28, OPT: 41 };
const RCODE_SERVFAIL = 2;
const HEADER = 12;
const BLOCK_TTL = 600; // Seconds a device remembers that a name is blocked.

export interface Query {
  name: string;
  type: number;
  /** The offset just after the question. */
  end: number;
  hasOpt: boolean;
}

/** Reads a possibly compressed name. Returns the name and the offset just after it. */
function readName(
  bytes: Uint8Array,
  offset: number,
): { name: string; next: number } {
  const labels: string[] = [];
  let next = -1;
  let jumps = 0;
  while (true) {
    const length = bytes[offset];
    if (length === undefined) throw new RangeError("truncated name");
    if (length === 0)
      return { name: labels.join("."), next: next === -1 ? offset + 1 : next };
    if ((length & 0xc0) === 0xc0) {
      if (offset + 1 >= bytes.length || ++jumps > 32)
        throw new RangeError("bad compression pointer");
      if (next === -1) next = offset + 2;
      offset = ((length & 0x3f) << 8) | bytes[offset + 1];
    } else if (length > 63 || offset + 1 + length > bytes.length) {
      throw new RangeError("bad label");
    } else {
      labels.push(
        String.fromCharCode(
          ...bytes.subarray(offset + 1, offset + 1 + length),
        ).toLowerCase(),
      );
      offset += 1 + length;
    }
  }
}

const viewOf = (bytes: Uint8Array) =>
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

/** Parses a query. Throws a RangeError unless it is a query with exactly one question. */
export function parseQuery(bytes: Uint8Array): Query {
  const view = viewOf(bytes);
  if (
    bytes.length < HEADER ||
    view.getUint16(2) & 0x8000 ||
    view.getUint16(4) !== 1
  ) {
    throw new RangeError("not a single-question query");
  }
  const { name, next } = readName(bytes, HEADER);
  if (next + 4 > bytes.length) throw new RangeError("truncated question");
  return {
    name,
    type: view.getUint16(next),
    end: next + 4,
    hasOpt: view.getUint16(10) > 0,
  };
}

/** Builds a query for the A record of `name`. */
export function makeQuery(name: string): Uint8Array {
  const labels = name
    .split(".")
    .flatMap((l) => [l.length, ...new TextEncoder().encode(l)]);
  return Uint8Array.of(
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
    ...labels,
    0,
    0,
    TYPE.A,
    0,
    1,
  );
}

/** Lists the CNAME targets in a response's answer section. */
export function cnameTargets(bytes: Uint8Array): string[] {
  const view = viewOf(bytes);
  const targets: string[] = [];
  let offset = HEADER;
  for (let i = view.getUint16(4); i > 0; i--)
    offset = readName(bytes, offset).next + 4;
  for (let i = view.getUint16(6); i > 0; i--) {
    offset = readName(bytes, offset).next;
    if (view.getUint16(offset) === TYPE.CNAME)
      targets.push(readName(bytes, offset + 10).name);
    offset += 10 + view.getUint16(offset + 8);
  }
  return targets;
}

function record(type: number, ttl: number, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const view = viewOf(out);
  view.setUint16(0, 0xc000 | HEADER); // Pointer to the question's name.
  view.setUint16(2, type);
  view.setUint16(4, 1); // Class IN.
  view.setUint32(6, ttl);
  view.setUint16(10, data.length);
  out.set(data, 12);
  return out;
}

function respond(
  query: Uint8Array,
  q: Query,
  rcode: number,
  answers: Uint8Array[],
  authority: Uint8Array[],
): Uint8Array {
  const opt = q.hasOpt
    ? [Uint8Array.of(0, 0, TYPE.OPT, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)]
    : [];
  const parts = [query.subarray(0, q.end), ...answers, ...authority, ...opt];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }

  const view = viewOf(out);
  view.setUint16(2, 0x8080 | (view.getUint16(2) & 0x0100) | rcode); // QR, RA, and the client's RD.
  view.setUint16(6, answers.length);
  view.setUint16(8, authority.length);
  view.setUint16(10, opt.length);
  return out;
}

/** Answers a blocked name with 0.0.0.0 or ::, and "no such record" for other types. */
export function blockedResponse(query: Uint8Array, q: Query): Uint8Array {
  if (q.type === TYPE.A)
    return respond(
      query,
      q,
      0,
      [record(TYPE.A, BLOCK_TTL, new Uint8Array(4))],
      [],
    );
  if (q.type === TYPE.AAAA)
    return respond(
      query,
      q,
      0,
      [record(TYPE.AAAA, BLOCK_TTL, new Uint8Array(16))],
      [],
    );

  // The SOA is what lets devices cache a "no such record" answer (RFC 2308).
  const soa = new Uint8Array(22); // Two empty names, then serial, refresh, retry, expire, minimum.
  const view = viewOf(soa);
  [1, 3600, 600, 86400, BLOCK_TTL].forEach((n, i) => {
    view.setUint32(2 + i * 4, n);
  });
  return respond(query, q, 0, [], [record(TYPE.SOA, BLOCK_TTL, soa)]);
}

export const servfail = (query: Uint8Array, q: Query) =>
  respond(query, q, RCODE_SERVFAIL, [], []);
