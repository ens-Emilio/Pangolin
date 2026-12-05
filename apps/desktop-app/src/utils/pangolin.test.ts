import { describe, expect, it } from 'vitest';
import {
  auditVaultItems,
  calculateEntropyBits,
  detectPhishingRisk,
  domainSupports2fa,
  estimateCrackTime,
  extractHostname,
  fuzzyMatch,
  generatePassword,
  getStrengthInfo,
  matchOrigin,
  resolveSyncConflict,
  type VaultItem,
} from './pangolin';
import { parseOtpAuthUri } from './qrTotp';

describe('desktop-app vault & security utils', () => {
  it('evaluates password entropy, strength levels, and crack time', () => {
    expect(calculateEntropyBits('')).toBe(0);
    expect(getStrengthInfo(20).level).toBe('weak');
    expect(getStrengthInfo(50).level).toBe('fair');
    expect(getStrengthInfo(75).level).toBe('strong');
    expect(getStrengthInfo(110).level).toBe('excellent');
    expect(estimateCrackTime(10)).toBeTruthy();
  });

  it('generates passwords with requested options', () => {
    const pw = generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    expect(pw).toHaveLength(24);
    expect(pw).not.toMatch(/[0O1lI]/);
  });

  it('performs fuzzy matching and 2FA domain lookup', () => {
    expect(fuzzyMatch('ghub', 'GitHub')).toBe(true);
    expect(fuzzyMatch('xyz', 'GitHub')).toBe(false);
    expect(domainSupports2fa('github.com')).toBe(true);
  });

  it('validates origin matching and phishing detection', () => {
    expect(extractHostname('https://login.example.com/auth')).toBe('login.example.com');
    expect(matchOrigin('https://sub.example.com', 'example.com')).toBe(true);
    expect(matchOrigin('https://evil-example.com', 'example.com')).toBe(false);

    const risk = detectPhishingRisk('https://githab.com', ['github.com']);
    expect(risk.suspicious).toBe(true);
  });

  it('audits weak and reused passwords across vault items', () => {
    const items: VaultItem[] = [
      {
        id: '1',
        title: 'Site A',
        username: 'alice',
        domain: 'http://site-a.example',
        password: '12345',
        tags: [],
        updatedAt: '2026-01-01T00:00:00Z',
      },
      {
        id: '2',
        title: 'Site B',
        username: 'alice',
        domain: 'https://site-b.example',
        password: '12345',
        tags: [],
        updatedAt: '2026-01-01T00:00:00Z',
      },
    ];
    const summary = auditVaultItems(items);
    expect(summary.reusedCount).toBeGreaterThanOrEqual(2);
    expect(summary.weakCount).toBeGreaterThanOrEqual(1);
    expect(summary.findings.length).toBeGreaterThan(0);
  });

  it('resolves sync conflicts using last-write-wins timestamp', () => {
    const older = { id: '1', updatedAt: '2026-01-01T00:00:00Z', value: 'old' };
    const newer = { id: '1', updatedAt: '2026-01-02T00:00:00Z', value: 'new' };
    expect(resolveSyncConflict(older, newer).value).toBe('new');
    expect(resolveSyncConflict(newer, older).value).toBe('new');
  });

  it('parses otpauth:// TOTP URIs', () => {
    const parsed = parseOtpAuthUri(
      'otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
    );
    expect(parsed).not.toBeNull();
    expect(parsed?.secret).toBe('JBSWY3DPEHPK3PXP');
    expect(parsed?.issuer).toBe('GitHub');
    expect(parseOtpAuthUri('https://example.com')).toBeNull();
  });
});
