/**
 * hadron-internal#171 (Gaby's LOCAL P3): `isForbiddenAddress` refuses an
 * address `isIP` calls IPv6 but `ipv6Bytes` cannot read. Through the real
 * `isIP` that branch is unreachable (every string it accepts decodes), so
 * `isIP` is stubbed here to reach it: the default must stay "refuse".
 */
import { describe, expect, it, vi } from 'vitest';

// vi.mock is hoisted and covers this whole file: every test added here gets the stubbed isIP below. A test that
// needs the real one belongs in another file.
vi.mock('node:net', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:net')>();
  return { ...real, isIP: (s: string) => (s === 'zz::1' ? 6 : real.isIP(s)) };
});

const { isForbiddenAddress } = await import('./guard.js');

describe('#171 an IPv6 the byte decoder cannot read', () => {
  it('is refused', () => {
    expect(isForbiddenAddress('zz::1')).toBe(true);
  });
});
