/**
 * hadron-internal#171: `isForbiddenAddress` judges the IPv4 that NAT64, 6to4
 * and Teredo (server and client) addresses carry, under ruling QVY = A: a
 * refused-class IPv4 inside is refused, a public one still passes. The
 * reading comes from `embeddedIpv4s`, the helper carried verbatim from
 * amatool-mcp `src/ssrfGuard.ts` (hadron-internal#172); it also covers the
 * SIIT form (`::ffff:0:a.b.c.d`), pinned here because the helper brings it.
 *
 * The helper itself is pinned in guard.embeddedIpv4s.test.ts.
 */
import { describe, expect, it } from 'vitest';
import { isForbiddenAddress, parseUrl, resolvePinned } from './guard.js';
import { UrlForbiddenError } from './errors.js';

describe('#171 NAT64 64:ff9b::/96 — judged by the embedded IPv4', () => {
  it.each([
    '64:ff9b::7f00:1', // 127.0.0.1 (the issue's case)
    '64:ff9b::127.0.0.1', // dotted
    '64:ff9b::a9fe:a9fe', // 169.254.169.254 metadata
    '64:ff9b::a00:1', // 10.0.0.1
    '64:FF9B::C0A8:101', // 192.168.1.1, uppercase
    '0064:ff9b:0000:0000:0000:0000:7f00:0001', // fully written
  ])('refuses %s (refused-class embedded)', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(true);
  });

  it.each(['64:ff9b::808:808', '64:ff9b::8.8.8.8'])('allows %s (public embedded)', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(false);
  });
});

describe('#171 6to4 2002::/16 — judged by the IPv4 in bytes 2-5', () => {
  it.each([
    '2002:7f00:1::', // 127.0.0.1 (the issue's case)
    '2002:a9fe:a9fe::1', // 169.254.169.254
    '2002:0a00:0001::1', // 10.0.0.1
    '2002:AC10:0001::', // 172.16.0.1, uppercase
  ])('refuses %s (refused-class embedded)', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(true);
  });

  it.each(['2002:808:808::1', '2002:5db8:d822::'])('allows %s (public embedded)', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(false);
  });
});

describe('#171 Teredo 2001:0000::/32 — server (bytes 4-7) and client (bytes 12-15, bit-inverted)', () => {
  it.each([
    '2001:0:7f00:1:0:0:f7f7:f7f7', // server 127.0.0.1, public client 8.8.8.8 (the issue's case)
    '2001:0:a9fe:a9fe::f7f7:f7f7', // server 169.254.169.254
    '2001:0:808:808:0:0:80ff:fffe', // public server, client ~80ff:fffe = 127.0.0.1 (the issue's case)
    '2001:0:808:808::f5ff:fffe', // public server, client 10.0.0.1
    '2001:0000:0808:0808:0000:0000:80FF:FFFE', // client 127.0.0.1, fully written, uppercase
  ])('refuses %s (refused-class server or client)', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(true);
  });

  it.each([
    '2001:0:808:808:0:0:f7f7:f7f7', // server 8.8.8.8, client ~f7f7:f7f7 = 8.8.8.8
    '2001:0:5db8:d822::a247:27dd', // server 93.184.216.34, client 93.184.216.34 (~a247:27dd)
  ])('allows %s (public server and client)', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(false);
  });

  it.each([
    '2001:1::7f00:1', // outside 2001:0000::/32
    '2001:db8::7f00:1', // documentation prefix next to Teredo
  ])('does not read an IPv4 out of the neighbour %s', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(false);
  });
});

describe('#171 SIIT ::ffff:0:0:0/96 — judged by the embedded IPv4 (from the shared helper)', () => {
  it.each(['::ffff:0:7f00:1', '::ffff:0:127.0.0.1', '::ffff:0:a00:1'])('refuses %s', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(true);
  });

  it.each(['::ffff:0:808:808', '::ffff:0:8.8.8.8'])('allows %s (public embedded)', (ip) => {
    expect(isForbiddenAddress(ip)).toBe(false);
  });
});

describe('#171 through resolvePinned (resolver answer and IP literal)', () => {
  it('refuses a host whose answer is a 6to4 address embedding loopback', async () => {
    const resolve = async () => [{ address: '2002:7f00:1::', family: 6 }];
    await expect(resolvePinned(parseUrl('https://evil.example/'), resolve)).rejects.toThrowError(UrlForbiddenError);
  });

  it('refuses a bracketed Teredo literal whose client is loopback', async () => {
    const resolve = async () => [];
    await expect(
      resolvePinned(parseUrl('http://[2001:0:808:808:0:0:80ff:fffe]/'), resolve),
    ).rejects.toThrowError(UrlForbiddenError);
  });

  it('pins a NAT64 literal that embeds a public IPv4', async () => {
    const resolve = async () => [];
    const addrs = await resolvePinned(parseUrl('http://[64:ff9b::808:808]/'), resolve);
    expect(addrs).toEqual([{ address: '64:ff9b::808:808', family: 6 }]);
  });
});
