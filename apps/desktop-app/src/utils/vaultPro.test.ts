import { describe, expect, it } from 'vitest';
import {
  applyBulkTag,
  applyTravelMode,
  buildFolderTree,
  evaluateMasterPasswordOnboarding,
  filterByAdvancedQuery,
  generateEmergencyKitHtml,
  parseAutoTypeSequence,
  restorePasswordFromHistory,
  validateAttachmentSize,
} from './vaultPro';
import type { VaultItem } from './pangolin';

describe('vaultPro (Pillar 6 #151–#160)', () => {
  const items: VaultItem[] = [
    {
      id: '1',
      title: 'Bank',
      username: 'alice',
      domain: 'bank.example',
      password: '123',
      tags: ['finance'],
      updatedAt: '2025-01-01T00:00:00Z',
    },
    {
      id: '2',
      title: 'GitHub',
      username: 'alice',
      domain: 'github.com',
      password: 'SuperStrongPassword!2026#',
      totpSecret: 'JBSWY3DPEHPK3PXP',
      tags: ['work'],
      updatedAt: '2026-12-01T00:00:00Z',
    },
  ];

  it('restores password history and validates attachment limits', () => {
    const res = restorePasswordFromHistory('curr', [{ pw: 'old1', at: '2026-01-01T00:00:00Z' }], 0);
    expect(res?.password).toBe('old1');
    expect(res?.history.length).toBe(2);
    expect(validateAttachmentSize(1024).ok).toBe(true);
    expect(validateAttachmentSize(20 * 1024 * 1024).ok).toBe(false);
  });

  it('builds nested folder trees and filters with advanced search operators', () => {
    const tree = buildFolderTree(['Work/Prod/AWS', 'Work/Staging']);
    expect(tree[0].name).toBe('Work');
    expect(tree[0].children.length).toBe(2);

    expect(filterByAdvancedQuery(items, 'is:weak')).toHaveLength(1);
    expect(filterByAdvancedQuery(items, 'has:totp')).toHaveLength(1);
    expect(filterByAdvancedQuery(items, 'tag:work')).toHaveLength(1);
    expect(filterByAdvancedQuery(items, 'older:90d', Date.parse('2026-12-05T00:00:00Z'))).toHaveLength(1);
  });

  it('supports bulk tags, auto-type parsing, travel mode, emergency kit, and onboarding', () => {
    const tagged = applyBulkTag(items, new Set(['2']), 'critical');
    expect(tagged[1].tags).toContain('critical');

    expect(parseAutoTypeSequence('{USERNAME}{TAB}{PASSWORD}{ENTER}')).toEqual([
      'USERNAME',
      'TAB',
      'PASSWORD',
      'ENTER',
    ]);

    expect(applyTravelMode(items, true)).toHaveLength(1);
    expect(generateEmergencyKitHtml('a@b.com', 'ABCD-1234')).toContain('ABCD-1234');
    expect(evaluateMasterPasswordOnboarding('password').acceptable).toBe(false);
    expect(evaluateMasterPasswordOnboarding('Correct-Horse-Battery-99!').acceptable).toBe(true);
  });
});
