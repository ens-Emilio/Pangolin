import { ShieldAlert } from 'lucide-react';
import { EntropyMeter } from './EntropyMeter';
import {
  checkHibpKAnonymity,
  domainSupports2fa,
  type AuditSummary,
  type VaultItem,
} from '../utils/pangolin';

interface AuditPanelProps {
  auditSummary: AuditSummary;
  items: VaultItem[];
  hibpChecking: boolean;
  setHibpChecking: (checking: boolean) => void;
  hibpResults: Record<string, number>;
  setHibpResults: (results: Record<string, number>) => void;
  appendSecLog: (event: string) => void;
  handleLoadForEdit: (item: VaultItem) => void;
  securityLogs: Array<{ ts: string; event: string }>;
  t: {
    totalAnalyzed: string;
    weakPasswords: string;
    reusedPasswords: string;
    noTotp: string;
    fix: string;
  };
}

export function AuditPanel({
  auditSummary,
  items,
  hibpChecking,
  setHibpChecking,
  hibpResults,
  setHibpResults,
  appendSecLog,
  handleLoadForEdit,
  securityLogs,
  t,
}: AuditPanelProps) {
  return (
    <div className="flex flex-col gap-3">
      <div className="pangolin-glass-well flex flex-wrap items-center gap-6 rounded-[8px] px-4 py-3 text-[0.85rem]">
        <div>
          <span className="text-[var(--muted)]">Score: </span>
          <strong className="font-pangolin-mono text-[var(--text)]">
            {Math.max(
              0,
              100 -
                auditSummary.weakCount * 15 -
                auditSummary.reusedCount * 12 -
                auditSummary.missingTotpCount * 3
            )}
            /100
          </strong>
        </div>
        <div>
          <span className="text-[var(--muted)]">{t.totalAnalyzed} </span>
          <strong className="font-pangolin-mono text-[var(--text)]">
            {auditSummary.totalItems}
          </strong>
        </div>
        <div>
          <span className="text-[var(--muted)]">{t.weakPasswords} </span>
          <strong
            className="font-pangolin-mono"
            style={{ color: auditSummary.weakCount > 0 ? 'var(--danger)' : 'var(--success)' }}
          >
            {auditSummary.weakCount}
          </strong>
        </div>
        <div>
          <span className="text-[var(--muted)]">{t.reusedPasswords} </span>
          <strong
            className="font-pangolin-mono"
            style={{ color: auditSummary.reusedCount > 0 ? 'var(--warning)' : 'var(--success)' }}
          >
            {auditSummary.reusedCount}
          </strong>
        </div>
        <div>
          <span className="text-[var(--muted)]">{t.noTotp} </span>
          <strong className="font-pangolin-mono text-[var(--text)]">
            {auditSummary.missingTotpCount}
          </strong>
        </div>
        <button
          type="button"
          disabled={hibpChecking || items.length === 0}
          onClick={async () => {
            setHibpChecking(true);
            const res: Record<string, number> = {};
            for (const it of items) {
              try {
                res[it.id] = await checkHibpKAnonymity(it.password);
              } catch {
                res[it.id] = 0;
              }
            }
            setHibpResults(res);
            setHibpChecking(false);
            appendSecLog('hibp_k_anonymity_scan');
          }}
          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm ml-auto"
        >
          {hibpChecking ? 'Verificando HIBP...' : 'Verificar Vazamentos (HIBP)'}
        </button>
      </div>

      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
        {auditSummary.findings.map((finding) => {
          const targetItem = items.find((i) => i.id === finding.itemId);
          return (
            <div
              key={finding.itemId}
              className="pangolin-glass-row flex items-center justify-between gap-3 rounded-[8px] px-3 py-2.5"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  {(finding.isWeak || finding.isReused) && (
                    <ShieldAlert
                      size={14}
                      style={{ color: finding.isWeak ? 'var(--danger)' : 'var(--warning)' }}
                    />
                  )}
                  <span className="truncate text-[0.9rem] font-semibold text-[var(--text)]">
                    {finding.title}
                  </span>
                  {targetItem && finding.missingTotp && domainSupports2fa(targetItem.domain) && (
                    <span className="rounded bg-[var(--warning)]/20 px-1.5 py-0.5 text-[0.68rem] font-semibold text-[var(--warning)]">
                      2FA disponível
                    </span>
                  )}
                  {(hibpResults[finding.itemId] ?? 0) > 0 && (
                    <span className="rounded bg-[var(--danger)]/20 px-1.5 py-0.5 text-[0.68rem] font-semibold text-[var(--danger)]">
                      HIBP: {hibpResults[finding.itemId]}x
                    </span>
                  )}
                  {targetItem &&
                    Date.now() - new Date(targetItem.updatedAt).getTime() >
                      90 * 24 * 60 * 60 * 1000 && (
                      <span className="rounded bg-[var(--warning)]/20 px-1.5 py-0.5 text-[0.68rem] font-semibold text-[var(--warning)]">
                        &gt; 90d
                      </span>
                    )}
                </div>
                <div className="mt-1.5">
                  <EntropyMeter bits={finding.bits} />
                </div>
              </div>
              {targetItem && (finding.isWeak || finding.isReused || finding.missingTotp) && (
                <button
                  type="button"
                  onClick={() => handleLoadForEdit(targetItem)}
                  className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
                >
                  {t.fix}
                </button>
              )}
            </div>
          );
        })}
      </div>

      {securityLogs.length > 0 && (
        <div className="pangolin-glass-well rounded-[8px] p-3 text-[0.78rem]">
          <div className="mb-1.5 font-semibold text-[var(--text)]">
            Logs Locais de Segurança ({securityLogs.length})
          </div>
          <div className="flex max-h-[120px] flex-col gap-1 overflow-y-auto font-pangolin-mono text-[var(--muted)]">
            {securityLogs.map((log, i) => (
              <div key={`${log.ts}-${i}`}>
                [{log.ts}] {log.event}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
