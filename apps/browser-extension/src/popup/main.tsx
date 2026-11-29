import { createRoot } from 'react-dom/client';
import { Popup } from './Popup';
import { SEED_VAULT_ITEMS } from '../../utils/seedVault';
import type { VaultItem } from '../../utils/pangolin';
import { useState } from 'react';

function App() {
  const [vaultItems] = useState<VaultItem[]>(SEED_VAULT_ITEMS);
  return <Popup items={vaultItems} />;
}

createRoot(document.getElementById('root')!).render(<App />);
