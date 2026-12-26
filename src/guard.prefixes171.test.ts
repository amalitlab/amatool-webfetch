/**
 * hadron-internal#171, widened by the coordinator (Peter, team chat #207748):
 * this guard refuses local-use NAT64 `64:ff9b:1::/48` (RFC 8215) and
 * site-local `fec0::/10` (RFC 3879) OUTRIGHT, as amatool-mcp does and as
 * cor:api:130:02 now words it (Proposed). The local-use operator chooses
 * where an IPv4 sits, so nothing in it is read as an IPv4, and a public value
 * in the low 32 bits is refused too. Site-local embeds no IPv4 at all.
 */
import { describe, expect, it } from 'vitest';
import { isForbiddenAddress, parseUrl, resolvePinned } from './guard.js';
import { UrlForbiddenError } from './errors.js';

describe('#171 local-use NAT64 64:ff9b:1::/48 — refused outright', () => {
  it.each([
    '64:ff9b:1::7f00:1', // low 32 bits 127.0.0.1
    '64:ff9b:1::808:808', // low 32 bits public 8.8.8.8: still refused
    '64:ff9b:1:808:808::', // RFC 6052 /64 placement of 8.8.8.8
    '64:ff9b:1:ffff:ffff:ffff:ffff:ffff', // top of the /48
    '64:FF9B:1::808:808', // uppercase
    '0064:ff9b:0001:0000:0000:0000:0808:0808', // fully written
  ])('refuses %s', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(true);
  });

  it.each(['64:ff9b:2::808:808', '64:ff9b:0:1::808:808'])('leaves the neighbour %s allowed', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(false);
  });
});

describe('#171 site-local fec0::/10 — refused outright', () => {
  it.each([
    'fec0::1',
    'fec0::808:808', // public-looking low bits: no embedding, still refused
    'fed0:1:2:3::4',
    'feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', // top of the /10
    'FEC0::1', // uppercase
  ])('refuses %s', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(true);
  });

  it.each([
    '20c0::1', // second byte 0xc0 matches the /10's mask: only the first-byte check (0xfe) keeps it out
    '26ff::1', // likewise, second byte 0xff
    // public, with 0xc0 in its third byte: red only for a mask read from byte 2 instead of byte 1 with the
    // first-byte check gone (`(bytes[2] & 0xc0) === 0xc0`), a mutant the fec0 refusals above already catch, so
    // it pins nothing alone
    '2600:c000::1',
  ])('allows the public neighbour %s', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(false);
  });
});

describe('#171 prefixes through resolvePinned', () => {
  it.each(['http://[64:ff9b:1::808:808]/', 'http://[fec0::1]:8080/'])('refuses the literal %s', async (raw) => {
    await expect(resolvePinned(parseUrl(raw), async () => [])).rejects.toThrowError(UrlForbiddenError);
  });
});
