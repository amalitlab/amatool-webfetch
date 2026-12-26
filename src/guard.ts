/**
 * Egress guard — the cor:api:130:02 policy, ported from amalit-server's
 * src/lib/webFetch.ts (PR-486-reviewed) with GraphQL errors swapped for this
 * tool's typed catalog.
 *
 * `isForbiddenAddress` started as a verbatim copy of the core
 * implementation; core has since added ranges, and the IPv4 an IPv6 address
 * carries is now read by `embeddedIpv4s`, which is VERBATIM amatool-mcp's
 * (hadron-internal#171, #172). Keep that helper identical in both tools.
 *
 * Unlike core's resolve-then-fetch (a documented, accepted TOCTOU for
 * user-initiated imports), this tool PINS the validated addresses: the
 * resolver output returned by `resolvePinned` feeds a custom dispatcher
 * lookup, so the actual connection can never be re-resolved to a private
 * address by a hostile nameserver (cor:api:130:02's condition for exposing
 * fetch to autonomous agents).
 */

import { isIP } from 'node:net';
import { UrlForbiddenError, UrlUnresolvableError, ValidationError } from './errors.js';

export const MAX_URL_CHARS = 2_000;

/** The first six bytes of local-use NAT64, `64:ff9b:1::/48` (RFC 8215). */
const LOCAL_USE_NAT64 = [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01] as const;

/** True when `bytes` starts with `prefix`. */
const hasPrefix = (bytes: readonly number[], prefix: readonly number[]): boolean => prefix.every((x, i) => bytes[i] === x);

/**
 * True when the address must not be fetched server-side. Covers the classic
 * bypass shapes: decimal IPv4 literals arrive here already normalized by the
 * resolver, `[::1]` via the IPv6 branch, IPv4-mapped IPv6 via unwrapping,
 * and the cloud metadata endpoint via 169.254/16.
 *
 * Spec: cor:web:010:01 (deny-by-address-class — the classifier shared with core).
 */
export function isForbiddenAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) {
    const octets = ip.split('.').map(Number);
    const [a, b] = octets;
    if (octets.length !== 4 || octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) return true;
    return (
      a === 0 || // 0.0.0.0/8 ("this network" — hits localhost on Linux)
      a === 10 || // 10/8
      a === 127 || // loopback
      (a === 100 && b >= 64 && b <= 127) || // 100.64/10 CGNAT
      (a === 169 && b === 254) || // link-local incl. 169.254.169.254 metadata
      (a === 172 && b >= 16 && b <= 31) || // 172.16/12
      (a === 192 && b === 168) || // 192.168/16
      a >= 224 // multicast + reserved + broadcast
    );
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    // An IPv6 address that carries an IPv4 one (mapped, SIIT, compatible,
    // NAT64, 6to4, Teredo) is judged by the IPv4 rules on EVERY address it
    // carries; a public one still passes (ruling QVY = A, hadron-internal#171).
    // Read from the decoded bytes, so the dotted (::ffff:127.0.0.1) and hex
    // (::ffff:7f00:1) shapes are the same address: the hex form bypassed a
    // dotted-only unwrap (PR-486 review, Codex P1 / Gemini critical).
    // `::` and `::1` are read as 0.0.0.0 and 0.0.0.1 there, refused by 0/8.
    const bytes = ipv6Bytes(lower);
    if (bytes === null) return true; // unparseable: never fetch it
    // fec0::/10 site-local: deprecated (RFC 3879) but still routed by some
    // hosts; it embeds no IPv4, so it is refused outright (hadron-internal#171,
    // widened to match amatool-mcp; cor:api:130:02 "reserved")
    if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0xc0) return true;
    // 64:ff9b:1::/48 local-use NAT64 (RFC 8215): local by definition, and the
    // IPv4's position is the operator's choice, so refused outright
    if (hasPrefix(bytes, LOCAL_USE_NAT64)) return true;
    const embedded = embeddedIpv4s(bytes);
    if (embedded !== null) return embedded.some((v4) => isForbiddenAddress(v4));
    if (/^f[cd]/.test(lower)) return true; // fc00::/7 ULA
    if (/^fe[89ab]/.test(lower)) return true; // fe80::/10 link-local
    if (/^ff/.test(lower)) return true; // multicast
    return false;
  }
  // Not an IP at all — callers pass resolver output, so treat as forbidden.
  return true;
}

/**
 * The 16 bytes of an IPv6 literal, or null when it cannot be read. Works on
 * the full 8-group expansion, with a trailing dotted quad folded into two
 * groups, so `::` compression, leading zeros and the dotted/hex shapes can't
 * dodge a range check. A zone id (`fe80::1%eth0`) is dropped first. Every
 * group is 1-4 hex digits: an empty one is read only where `::` expands, so a
 * lone leading or trailing colon is refused.
 *
 * Local to this tool: amatool-mcp decodes with its own parser, and only
 * `embeddedIpv4s` is shared verbatim.
 */
export function ipv6Bytes(ip6: string): number[] | null {
  let s = ip6.toLowerCase();
  const zone = s.indexOf('%');
  if (zone !== -1) s = s.slice(0, zone);
  // Fold a trailing dotted-quad into two hex groups so the expansion below
  // is uniform.
  const dotted = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const parts = dotted[2].split('.').map(Number);
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p > 255)) return null;
    s =
      dotted[1] +
      ((parts[0] << 8) | parts[1]).toString(16) +
      ':' +
      ((parts[2] << 8) | parts[3]).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 && missing < 0) return null;
  const groups =
    halves.length === 2 ? [...head, ...Array<string>(missing).fill('0'), ...tail] : head;
  if (groups.length !== 8) return null;
  if (groups.some((x) => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  return groups.flatMap((x) => {
    const n = parseInt(x, 16);
    return [n >> 8, n & 0xff];
  });
}

/**
 * The IPv4 addresses an IPv6 address carries, read from its 16 bytes, or null
 * when it carries none. Every embedding form goes through here, so each is
 * judged by the same IPv4 rules:
 *
 * - `::ffff:0:0/96` IPv4-mapped, and `::ffff:0:0:0/96` SIIT IPv4-translated
 *   (RFC 2765): the low 32 bits.
 * - `::/96` IPv4-compatible (deprecated): the low 32 bits. `::` and `::1` fall
 *   here too, as 0.0.0.0 and 0.0.0.1, both refused by the 0.0.0.0/8 rule.
 * - `64:ff9b::/96` NAT64 well-known prefix (RFC 6052): the low 32 bits.
 * - `2002::/16` 6to4 (RFC 3056): bytes 2-5.
 * - `2001:0000::/32` Teredo (RFC 4380): the server (bytes 4-7) AND the client
 *   (bytes 12-15, bit-inverted); a caller judges every address returned.
 *
 * Local-use NAT64 (`64:ff9b:1::/48`) is not here: its operator chooses where
 * the IPv4 sits, so the guard refuses the prefix instead.
 *
 * `b` must be the 16 bytes of an IPv6 address: any other length throws a
 * RangeError instead of reading at the wrong offsets.
 *
 * Kept VERBATIM in both tools (amatool-mcp `src/ssrfGuard.ts`, amatool-webfetch
 * `src/guard.ts`), so the two guards read embedded IPv4 by one rule (spec
 * QVY = A: judge the address inside). `npm run check:helper-drift` compares
 * this copy with the other tool's in CI. Change both or neither.
 */
export function embeddedIpv4s(b: readonly number[]): string[] | null {
  if (b.length !== 16) throw new RangeError(`embeddedIpv4s needs the 16 bytes of an IPv6 address, not ${b.length}`);
  const zeros = (from: number, to: number): boolean => b.slice(from, to).every((x) => x === 0);
  const v4 = (at: number, invert = 0): string => b.slice(at, at + 4).map((x) => x ^ invert).join('.');

  if (zeros(0, 10) && b[10] === 0xff && b[11] === 0xff) return [v4(12)]; // ::ffff:0:0/96 mapped
  if (zeros(0, 8) && b[8] === 0xff && b[9] === 0xff && zeros(10, 12)) return [v4(12)]; // ::ffff:0:0:0/96 SIIT
  if (zeros(0, 12)) return [v4(12)]; // ::/96 compatible, incl. :: and ::1
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && zeros(4, 12)) return [v4(12)]; // 64:ff9b::/96 NAT64
  if (b[0] === 0x20 && b[1] === 0x02) return [v4(2)]; // 2002::/16 6to4
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x00 && b[3] === 0x00) return [v4(4), v4(12, 0xff)]; // 2001::/32 Teredo
  return null;
}

/** Parse and structurally validate a caller-supplied URL (scheme + length). */
export function parseUrl(raw: string): URL {
  if (raw.length > MAX_URL_CHARS) {
    throw new ValidationError('url', `URL exceeds ${MAX_URL_CHARS} characters`);
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ValidationError('url', 'malformed URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ValidationError('url', `unsupported URL scheme "${url.protocol}" — only http and https are allowed`);
  }
  // Userinfo (`https://user:pass@host`) is a credential channel that dodges
  // the `auth` field's cross-origin drop — force credentials through `auth`.
  // Spec: cor:web:010:02 (credentials only via the dedicated auth channel).
  if (url.username !== '' || url.password !== '') {
    throw new ValidationError('url', 'credentials must be passed via the "auth" field, not embedded in the URL');
  }
  return url;
}

export interface ResolvedAddress {
  address: string;
  family: number;
}

/** DNS resolution seam — injectable so tests never touch the network. */
export type Resolver = (hostname: string) => Promise<ResolvedAddress[]>;

/**
 * Validate a URL's host and return the addresses to PIN the connection to.
 * IP literals are validated directly; hostnames are resolved and EVERY
 * address must be public — a mixed answer is exactly the rebinding trick
 * this guard exists for. The returned list feeds the pinned dispatcher; the
 * actual fetch never resolves DNS again.
 *
 * Spec: cor:web:010:01 (any-resolved-address rule; the pin set feeds the dispatcher).
 */
export async function resolvePinned(url: URL, resolve: Resolver): Promise<ResolvedAddress[]> {
  // URL.hostname wraps IPv6 in brackets — strip for isIP/lookup.
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const literalFamily = isIP(host);
  if (literalFamily) {
    if (isForbiddenAddress(host)) throw new UrlForbiddenError(host);
    return [{ address: host, family: literalFamily }];
  }
  let addrs: ResolvedAddress[];
  try {
    addrs = await resolve(host);
  } catch {
    throw new UrlUnresolvableError(host);
  }
  if (addrs.length === 0) throw new UrlUnresolvableError(host);
  for (const { address } of addrs) {
    if (isForbiddenAddress(address)) throw new UrlForbiddenError(host);
  }
  return addrs;
}
