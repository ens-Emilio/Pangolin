import { describe, expect, it } from 'vitest';
import {
  calculateEntropyBits,
  detectPhishingRisk,
  extractHostname,
  generatePassword,
  matchOrigin,
  matchOriginWithRule,
} from './pangolin';
import { formatTotpCode } from '../../../shared/totp';

describe('browser-extension security & vault utils', () => {
  it('generates passwords with requested length and respects excludeAmbiguous', () => {
    const pw = generatePassword({
      length: 32,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: false,
      excludeAmbiguous: true,
    });
    expect(pw).toHaveLength(32);
    expect(pw).not.toMatch(/[0O1lI]/);
  });

  it('returns empty password when no character sets are selected', () => {
    expect(
      generatePassword({
        length: 16,
        uppercase: false,
        lowercase: false,
        numbers: false,
        symbols: false,
        excludeAmbiguous: false,
      }),
    ).toBe('');
  });

  it('calculates entropy bits accurately', () => {
    expect(calculateEntropyBits('')).toBe(0);
    expect(calculateEntropyBits('abcdefgh')).toBeCloseTo(Math.log2(26 ** 8), 5);
    expect(calculateEntropyBits('Ab1!Ab1!')).toBeGreaterThan(calculateEntropyBits('abcdefgh'));
  });

  it('extracts hostnames and matches origins strictly', () => {
    expect(extractHostname('https://app.github.com/login')).toBe('app.github.com');
    expect(extractHostname('not-a-url')).toBe('');

    expect(matchOrigin('https://github.com/login', 'github.com')).toBe(true);
    expect(matchOrigin('https://gist.github.com/user', 'github.com')).toBe(true);
    expect(matchOrigin('https://evil-github.com/login', 'github.com')).toBe(false);
    expect(matchOrigin('https://github.com.evil.com', 'github.com')).toBe(false);
  });

  it('supports exact, base_domain, and regex origin matching rules', () => {
    expect(matchOriginWithRule('https://app.example.com', 'https://app.example.com', 'exact')).toBe(true);
    expect(matchOriginWithRule('https://sub.example.com', 'https://app.example.com', 'exact')).toBe(false);
    expect(matchOriginWithRule('https://sub.example.com', 'example.com', 'base_domain')).toBe(true);
    expect(matchOriginWithRule('https://staging-2.example.com', '^staging-\\d+\\.example\\.com$', 'regex')).toBe(true);
    expect(matchOriginWithRule('https://staging.example.com', '[invalid-regex', 'regex')).toBe(false);
  });

  it('detects typosquatting phishing domains without false positives on valid subdomains', () => {
    const vaultDomains = ['github.com', 'google.com'];
    expect(detectPhishingRisk('https://github.com/login', vaultDomains).suspicious).toBe(false);
    expect(detectPhishingRisk('https://gist.github.com', vaultDomains).suspicious).toBe(false);

    const typo = detectPhishingRisk('https://githob.com/login', vaultDomains);
    expect(typo.suspicious).toBe(true);
    expect(typo.reason).toContain('github.com');
  });

  it('computes RFC 6238 SHA-1 TOTP codes via shared/totp', async () => {
    // RFC 6238 test secret ("12345678901234567890" in Base32) at T = 59s -> 287082
    const result = await formatTotpCode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59_000);
    expect(result.code).toBe('287 082');
    expect(result.remainingSec).toBe(1);
  });
});
