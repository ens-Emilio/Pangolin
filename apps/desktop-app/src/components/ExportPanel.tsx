import { Check, Copy, Download } from 'lucide-react';
import type { VaultItem } from '../utils/pangolin';
import { generateEmergencyKitHtml } from '../utils/vaultPro';
import {
  exportCsvVault,
  importCsvVault,
  importEncryptedBackup,
  importExternalVault,
  listVaultItems,
} from '../utils/tauriBridge';

interface ExportPanelProps {
  encryptedPayload: string;
  panelCopied: boolean;
  csvImportMsg: string | null;
  setCsvImportMsg: (msg: string | null) => void;
  setItems: (items: VaultItem[]) => void;
  sendSecretInput: string;
  setSendSecretInput: (val: string) => void;
  sendGeneratedLink: string;
  setSendGeneratedLink: (val: string) => void;
  handleCopyPanelText: (text: string) => Promise<void> | void;
  handleDownloadBackup: () => void;
  appendSecLog: (event: string) => void;
  t: {
    exportDesc: string;
    jsonCopied: string;
    copyJson: string;
    downloadJson: string;
  };
}

export function ExportPanel({
  encryptedPayload,
  panelCopied,
  csvImportMsg,
  setCsvImportMsg,
  setItems,
  sendSecretInput,
  setSendSecretInput,
  sendGeneratedLink,
  setSendGeneratedLink,
  handleCopyPanelText,
  handleDownloadBackup,
  appendSecLog,
  t,
}: ExportPanelProps) {
  return (
    <div className="flex flex-col gap-3">
      <p className="text-[0.85rem] text-[var(--muted)]">{t.exportDesc}</p>
      <pre className="font-pangolin-mono pangolin-glass-well max-h-[260px] overflow-auto rounded-[8px] p-3 text-[0.8rem] leading-relaxed text-[var(--text)]">
        <code>{encryptedPayload}</code>
      </pre>
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => void handleCopyPanelText(encryptedPayload)}
          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
          style={
            panelCopied
              ? { color: 'var(--success)', borderColor: 'var(--success)' }
              : undefined
          }
        >
          {panelCopied ? <Check size={14} /> : <Copy size={14} />}
          {panelCopied ? t.jsonCopied : t.copyJson}
        </button>
        <button
          type="button"
          onClick={handleDownloadBackup}
          className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
        >
          <Download size={14} />
          {t.downloadJson}
        </button>
        <button
          type="button"
          onClick={async () => {
            const csv = await exportCsvVault();
            if (!csv) return;
            const blob = new Blob([csv], { type: 'text/csv' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'pangolin-export.csv';
            a.click();
            URL.revokeObjectURL(url);
          }}
          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
        >
          Export CSV
        </button>
        <label className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm cursor-pointer">
          Import CSV
          <input
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              try {
                const count = await importCsvVault(await file.text());
                setItems(await listVaultItems());
                setCsvImportMsg(`+${count} credenciais importadas`);
              } catch (error) {
                setCsvImportMsg(String(error));
              } finally {
                e.target.value = '';
              }
            }}
          />
        </label>
        <label className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm cursor-pointer">
          Restaurar Backup (.json)
          <input
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              const pw = window.prompt('Senha mestre do backup criptografado:');
              if (!pw) {
                e.target.value = '';
                return;
              }
              try {
                const count = await importEncryptedBackup(await file.text(), pw);
                setItems(await listVaultItems());
                setCsvImportMsg(`+${count} itens restaurados do backup`);
              } catch (error) {
                setCsvImportMsg(String(error));
              } finally {
                e.target.value = '';
              }
            }}
          />
        </label>
        <label className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm cursor-pointer">
          Bitwarden (.json)
          <input
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              try {
                const count = await importExternalVault('bitwarden', await file.text());
                setItems(await listVaultItems());
                setCsvImportMsg(`+${count} itens importados do Bitwarden`);
              } catch (error) {
                setCsvImportMsg(String(error));
              } finally {
                e.target.value = '';
              }
            }}
          />
        </label>
        <label className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm cursor-pointer">
          KeePass (.csv)
          <input
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              try {
                const count = await importExternalVault('keepass', await file.text());
                setItems(await listVaultItems());
                setCsvImportMsg(`+${count} itens importados do KeePass`);
              } catch (error) {
                setCsvImportMsg(String(error));
              } finally {
                e.target.value = '';
              }
            }}
          />
        </label>
        <label className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm cursor-pointer">
          1Password (.csv)
          <input
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              try {
                const count = await importExternalVault('1password', await file.text());
                setItems(await listVaultItems());
                setCsvImportMsg(`+${count} itens importados do 1Password`);
              } catch (error) {
                setCsvImportMsg(String(error));
              } finally {
                e.target.value = '';
              }
            }}
          />
        </label>
        <button
          type="button"
          onClick={() => {
            const html = generateEmergencyKitHtml('local-vault', 'Use sua Recovery Key 256-bit gerada na criação do cofre');
            const blob = new Blob([html], { type: 'text/html' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'pangolin-emergency-kit.html';
            a.click();
            URL.revokeObjectURL(url);
          }}
          className="pangolin-btn pangolin-btn-secondary pangolin-btn-sm"
        >
          Emergency Kit (.html)
        </button>
        {csvImportMsg && (
          <span role="status" className="text-[0.8rem]">{csvImportMsg}</span>
        )}
      </div>
      <div className="pangolin-glass-well mt-2 flex flex-col gap-2 rounded-[8px] p-3">
        <strong className="text-[0.85rem] text-[var(--text)]">
          Pangolin Send (Link Efêmero E2E)
        </strong>
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={sendSecretInput}
            onChange={(e) => setSendSecretInput(e.target.value)}
            placeholder="Segredo para compartilhar com criptografia #key..."
            className="pangolin-input flex-1 py-1 text-[0.82rem]"
          />
          <button
            type="button"
            onClick={async () => {
              if (!sendSecretInput.trim()) return;
              const keyBytes = crypto.getRandomValues(new Uint8Array(32));
              const iv = crypto.getRandomValues(new Uint8Array(12));
              const cryptoKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
              const ct = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv },
                cryptoKey,
                new TextEncoder().encode(sendSecretInput)
              );
              const b64 = (arr: Uint8Array) => btoa(String.fromCharCode(...arr));
              const link = `pangolin://send/${b64(iv)}.${b64(new Uint8Array(ct))}#key=${b64(keyBytes)}`;
              setSendGeneratedLink(link);
              setSendSecretInput('');
              appendSecLog('pangolin_send_created');
            }}
            className="pangolin-btn pangolin-btn-primary pangolin-btn-sm"
          >
            Gerar Send E2E
          </button>
        </div>
        {sendGeneratedLink && (
          <code className="font-pangolin-mono break-all rounded bg-[var(--bg)] p-2 text-[0.75rem] text-[var(--text)]">
            {sendGeneratedLink}
          </code>
        )}
      </div>
    </div>
  );
}
