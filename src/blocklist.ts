// Looks names up in a sorted, newline-separated domain list without parsing it, so a
// cold start costs nothing and a lookup is a few microseconds.

const NEWLINE = 10;
const encoder = new TextEncoder();

/** Compiled lists: sorted domains, each followed by a newline. */
export interface Lists {
  block: Uint8Array;
  allow: Uint8Array;
}

/** Binary search for `name.subarray(from)` as a whole line of `list`. */
function hasLine(list: Uint8Array, name: Uint8Array, from: number): boolean {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    let start = (lo + hi) >> 1;
    while (start > lo && list[start - 1] !== NEWLINE) start--;

    let i = start;
    let j = from;
    while (j < name.length && list[i] === name[j]) {
      i++;
      j++;
    }

    if (j === name.length && list[i] === NEWLINE) return true;
    // A line that ends first sorts first; so does one with the smaller next byte.
    const lineIsSmaller = j < name.length && list[i] < name[j];
    if (lineIsSmaller) {
      while (list[i] !== NEWLINE) i++;
      lo = i + 1;
    } else {
      hi = start;
    }
  }
  return false;
}

/** Returns the most specific of `name` and its parents found in `list`, or ''. */
export function findDomain(list: Uint8Array, name: string): string {
  const bytes = encoder.encode(name);
  for (let at = 0; at !== -1; ) {
    if (hasLine(list, bytes, at)) return name.slice(at);
    const dot = name.indexOf(".", at);
    at = dot === -1 ? -1 : dot + 1;
  }
  return "";
}

/** The rule blocking `name`, or '' if it may resolve. The most specific rule wins. */
export function blockingRule(lists: Lists, name: string): string {
  const blocked = findDomain(lists.block, name);
  if (!blocked) return "";
  return findDomain(lists.allow, name).length > blocked.length ? "" : blocked;
}
