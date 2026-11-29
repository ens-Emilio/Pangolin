export type Locale = 'pt-BR' | 'en' | 'es';

export const LOCALE_LABELS: Record<Locale, string> = {
  'pt-BR': 'PT',
  en: 'EN',
  es: 'ES',
};

export interface Translations {
  subtitle: string;
  masterPassword: string;
  masterPasswordPlaceholder: string;
  unlock: string;
  unlocking: string;
  createVault: string;
  vaultLockedDefault: string;
  vaultLockedAuto: string;
  vaultLockedManual: string;
  derivingKey: string;
  vaultUnlocked: string;
  invalidMasterPwLength: string;
  wrongMasterPw: string;
  authFooter: string;
  recoverWithKey: string;
  backToUnlock: string;
  recoveryKeyLabel: string;
  recoveryKeyPlaceholder: string;
  newMasterPwLabel: string;
  recoverVaultBtn: string;
  recoveryInvalid: string;
  recoverySuccess: string;
  recoveryBannerTitle: string;
  recoveryBannerDesc: string;
  recoverySavedBtn: string;
  modeWhite: string;
  modeBlack: string;
  synced: string;
  searchPlaceholder: string;
  audit: string;
  generator: string;
  export: string;
  themes: string;
  lock: string;
  newCredential: string;
  editCredential: string;
  cancelEdit: string;
  titleLabel: string;
  usernameLabel: string;
  domainLabel: string;
  passwordLabel: string;
  totpLabel: string;
  tagsLabel: string;
  saveCredential: string;
  updateCredential: string;
  clear: string;
  vaultHeading: string;
  itemSingular: string;
  itemPlural: string;
  emptyTitle: string;
  emptyHint: string;
  clearSearch: string;
  copyPassword: string;
  copied: string;
  delete: string;
  confirm: string;
  cancel: string;
  closeEsc: string;
  themesPanelTitle: string;
  defaultPaletteTitle: string;
  defaultPaletteDesc: string;
  customThemesTitle: string;
  customThemesDesc: string;
  customThemesSlot: string;
  generatorPanelTitle: string;
  generateNew: string;
  useInForm: string;
  lengthLabel: string;
  charsUnit: string;
  uppercase: string;
  lowercase: string;
  numbers: string;
  symbols: string;
  excludeAmbiguous: string;
  auditPanelTitle: string;
  totalAnalyzed: string;
  weakPasswords: string;
  reusedPasswords: string;
  noTotp: string;
  fix: string;
  exportPanelTitle: string;
  exportDesc: string;
  copyJson: string;
  jsonCopied: string;
  downloadJson: string;
  requiredFieldsError: string;
  credentialSaved: string;
  credentialUpdated: string;
  confirmMasterPassword: string;
  confirmMasterPasswordPlaceholder: string;
  passwordMismatch: string;
  createVaultHeading: string;
  createVaultDesc: string;
  changeMasterPwTitle: string;
  currentMasterPwLabel: string;
  changeMasterPwBtn: string;
  changeMasterPwSuccess: string;
  changeMasterPwError: string;
  resetVaultTitle: string;
  resetVaultDesc: string;
  resetVaultBtn: string;
  resetVaultConfirmBtn: string;
  resetVaultDone: string;
}

export const TRANSLATIONS: Record<Locale, Translations> = {
  'pt-BR': {
    subtitle: 'Zero-Knowledge · Criptografia Local',
    masterPassword: 'Senha Mestre',
    masterPasswordPlaceholder: 'Digite sua senha mestre',
    unlock: 'Desbloquear',
    unlocking: 'Desbloqueando...',
    createVault: 'Criar Cofre',
    vaultLockedDefault: 'Cofre bloqueado. Digite sua senha mestre para derivar a chave localmente.',
    vaultLockedAuto: 'Cofre bloqueado automaticamente por inatividade (5 min).',
    vaultLockedManual: 'Cofre bloqueado e memória sensível limpa. Digite a senha mestre.',
    derivingKey: 'Derivando chave com Argon2id...',
    vaultUnlocked: 'Chave derivada. Cofre desbloqueado.',
    invalidMasterPwLength: 'Senha mestre inválida. Use pelo menos 4 caracteres.',
    wrongMasterPw: 'Senha mestre incorreta. Tente novamente.',
    authFooter: 'Pressione Enter para desbloquear · Argon2id + XChaCha20-Poly1305',
    recoverWithKey: 'Recuperar com Chave de Recuperação',
    backToUnlock: 'Voltar para Senha Mestre',
    recoveryKeyLabel: 'Chave de Recuperação (256-bit)',
    recoveryKeyPlaceholder: 'XXXX-XXXX-XXXX-XXXX-...',
    newMasterPwLabel: 'Nova Senha Mestre',
    recoverVaultBtn: 'Recuperar Cofre e Redefinir Senha',
    recoveryInvalid: 'Chave de recuperação inválida ou senha muito curta.',
    recoverySuccess: 'Cofre recuperado e nova senha mestre aplicada!',
    recoveryBannerTitle: 'Salve sua Chave de Recuperação Local (Sem Backdoor)',
    recoveryBannerDesc: 'Esta chave 256-bit é a única forma de recuperar seu cofre caso esqueça a senha mestre. Guarde-a em local seguro offline.',
    recoverySavedBtn: 'Já salvei em local seguro',
    modeWhite: 'Modo White',
    modeBlack: 'Modo Black',
    synced: 'Cofre criptografado',
    searchPlaceholder: 'Buscar credenciais (Ctrl+K)',
    audit: 'Auditoria',
    generator: 'Gerador',
    export: 'Exportar',
    themes: 'Temas',
    lock: 'Bloquear',
    newCredential: 'Nova Credencial',
    editCredential: 'Editar Credencial',
    cancelEdit: 'Cancelar edição',
    titleLabel: 'Título',
    usernameLabel: 'Usuário ou E-mail',
    domainLabel: 'Domínio / Origem',
    passwordLabel: 'Senha',
    totpLabel: 'Segredo TOTP (opcional)',
    tagsLabel: 'Tags (separadas por vírgula)',
    saveCredential: 'Salvar Credencial',
    updateCredential: 'Atualizar Credencial',
    clear: 'Limpar',
    vaultHeading: 'Cofre de Credenciais',
    itemSingular: 'item',
    itemPlural: 'itens',
    emptyTitle: 'Nenhuma credencial encontrada',
    emptyHint: 'Adicione sua primeira credencial no formulário ao lado.',
    clearSearch: 'Limpar busca',
    copyPassword: 'Copiar Senha',
    copied: 'Copiado',
    delete: 'Excluir',
    confirm: 'Confirmar',
    cancel: 'Cancelar',
    closeEsc: 'Fechar (Esc)',
    themesPanelTitle: 'Aparência & Temas Personalizados',
    defaultPaletteTitle: 'Paleta Padrão (Black or White)',
    defaultPaletteDesc: 'Alterne entre o modo monocromático escuro (Black) e claro (White).',
    customThemesTitle: 'Temas Personalizados',
    customThemesDesc: 'Nenhum tema personalizado configurado no momento. Esta área está pronta para aplicar novos temas personalizados futuramente.',
    customThemesSlot: 'Slot de Temas Personalizados (em breve)',
    generatorPanelTitle: 'Gerador de Senhas Criptográfico',
    generateNew: 'Gerar Nova',
    useInForm: 'Usar no Formulário',
    lengthLabel: 'Comprimento',
    charsUnit: 'caracteres',
    uppercase: 'Maiúsculas (A–Z)',
    lowercase: 'Minúsculas (a–z)',
    numbers: 'Números (0–9)',
    symbols: 'Símbolos (!@#)',
    excludeAmbiguous: 'Excluir caracteres ambíguos',
    auditPanelTitle: 'Auditoria de Segurança do Cofre',
    totalAnalyzed: 'Total analisado:',
    weakPasswords: 'Senhas fracas (< 50 bits):',
    reusedPasswords: 'Senhas reutilizadas:',
    noTotp: 'Sem TOTP (2FA):',
    fix: 'Corrigir',
    exportPanelTitle: 'Backup Criptografado (Zero-Knowledge JSON)',
    exportDesc: 'O payload abaixo é selado localmente antes de qualquer exportação. A chave mestre nunca sai do dispositivo.',
    copyJson: 'Copiar JSON',
    jsonCopied: 'JSON Copiado',
    downloadJson: 'Baixar .json',
    requiredFieldsError: 'Preencha os campos obrigatórios destacados em vermelho.',
    credentialSaved: 'Credencial salva no cofre.',
    credentialUpdated: 'Credencial atualizada com sucesso.',
    confirmMasterPassword: 'Confirmar Senha Mestre',
    confirmMasterPasswordPlaceholder: 'Repita sua senha mestre',
    passwordMismatch: 'As senhas mestres não coincidem.',
    createVaultHeading: 'Criar Novo Cofre',
    createVaultDesc: 'Primeiro acesso detectado. Defina sua senha mestre local (ela nunca sai do dispositivo).',
    changeMasterPwTitle: 'Alterar Senha Mestre',
    currentMasterPwLabel: 'Senha Mestre Atual',
    changeMasterPwBtn: 'Atualizar Senha Mestre',
    changeMasterPwSuccess: 'Senha mestre alterada com sucesso.',
    changeMasterPwError: 'Senha atual incorreta ou nova senha inválida.',
    resetVaultTitle: 'Resetar Cofre (Apagar Dados Locais)',
    resetVaultDesc: 'Remove permanentemente o arquivo criptografado local para criar um cofre do zero.',
    resetVaultBtn: 'Resetar Cofre',
    resetVaultConfirmBtn: 'Confirmar Reset Permanente',
    resetVaultDone: 'Cofre resetado. Defina uma nova senha mestre para começar.',
  },
  en: {
    subtitle: 'Zero-Knowledge · Local Encryption',
    masterPassword: 'Master Password',
    masterPasswordPlaceholder: 'Enter your master password',
    unlock: 'Unlock',
    unlocking: 'Unlocking...',
    createVault: 'Create Vault',
    vaultLockedDefault: 'Vault locked. Enter your master password to derive the key locally.',
    vaultLockedAuto: 'Vault automatically locked due to inactivity (5 min).',
    vaultLockedManual: 'Vault locked and sensitive memory cleared. Enter your master password.',
    derivingKey: 'Deriving key with Argon2id...',
    vaultUnlocked: 'Key derived. Vault unlocked.',
    invalidMasterPwLength: 'Invalid master password. Use at least 4 characters.',
    wrongMasterPw: 'Incorrect master password. Please try again.',
    authFooter: 'Press Enter to unlock · Argon2id + XChaCha20-Poly1305',
    recoverWithKey: 'Recover with Recovery Key',
    backToUnlock: 'Back to Master Password',
    recoveryKeyLabel: 'Recovery Key (256-bit)',
    recoveryKeyPlaceholder: 'XXXX-XXXX-XXXX-XXXX-...',
    newMasterPwLabel: 'New Master Password',
    recoverVaultBtn: 'Recover Vault & Reset Password',
    recoveryInvalid: 'Invalid recovery key or password too short.',
    recoverySuccess: 'Vault recovered and new master password set!',
    recoveryBannerTitle: 'Save Your Local Recovery Key (No Backdoor)',
    recoveryBannerDesc: 'This 256-bit key is the only way to recover your vault if you forget your master password. Store it safely offline.',
    recoverySavedBtn: 'I saved it safely',
    modeWhite: 'White Mode',
    modeBlack: 'Black Mode',
    synced: 'Encrypted vault',
    searchPlaceholder: 'Search credentials (Ctrl+K)',
    audit: 'Audit',
    generator: 'Generator',
    export: 'Export',
    themes: 'Themes',
    lock: 'Lock',
    newCredential: 'New Credential',
    editCredential: 'Edit Credential',
    cancelEdit: 'Cancel edit',
    titleLabel: 'Title',
    usernameLabel: 'Username or Email',
    domainLabel: 'Domain / Origin',
    passwordLabel: 'Password',
    totpLabel: 'TOTP Secret (optional)',
    tagsLabel: 'Tags (comma-separated)',
    saveCredential: 'Save Credential',
    updateCredential: 'Update Credential',
    clear: 'Clear',
    vaultHeading: 'Credential Vault',
    itemSingular: 'item',
    itemPlural: 'items',
    emptyTitle: 'No credentials found',
    emptyHint: 'Add your first credential using the form on the left.',
    clearSearch: 'Clear search',
    copyPassword: 'Copy Password',
    copied: 'Copied',
    delete: 'Delete',
    confirm: 'Confirm',
    cancel: 'Cancel',
    closeEsc: 'Close (Esc)',
    themesPanelTitle: 'Appearance & Custom Themes',
    defaultPaletteTitle: 'Default Palette (Black or White)',
    defaultPaletteDesc: 'Switch between monochrome dark (Black) and light (White) modes.',
    customThemesTitle: 'Custom Themes',
    customThemesDesc: 'No custom theme configured yet. This area is ready to apply new custom themes in the future.',
    customThemesSlot: 'Custom Themes Slot (coming soon)',
    generatorPanelTitle: 'Cryptographic Password Generator',
    generateNew: 'Generate New',
    useInForm: 'Use in Form',
    lengthLabel: 'Length',
    charsUnit: 'chars',
    uppercase: 'Uppercase (A–Z)',
    lowercase: 'Lowercase (a–z)',
    numbers: 'Numbers (0–9)',
    symbols: 'Symbols (!@#)',
    excludeAmbiguous: 'Exclude ambiguous chars',
    auditPanelTitle: 'Vault Security Audit',
    totalAnalyzed: 'Total analyzed:',
    weakPasswords: 'Weak passwords (< 50 bits):',
    reusedPasswords: 'Reused passwords:',
    noTotp: 'Without TOTP (2FA):',
    fix: 'Fix',
    exportPanelTitle: 'Encrypted Backup (Zero-Knowledge JSON)',
    exportDesc: 'The payload below is sealed locally before export. Your master key never leaves the device.',
    copyJson: 'Copy JSON',
    jsonCopied: 'JSON Copied',
    downloadJson: 'Download .json',
    requiredFieldsError: 'Please fill in the required fields highlighted in red.',
    credentialSaved: 'Credential saved to vault.',
    credentialUpdated: 'Credential updated successfully.',
    confirmMasterPassword: 'Confirm Master Password',
    confirmMasterPasswordPlaceholder: 'Repeat your master password',
    passwordMismatch: 'Master passwords do not match.',
    createVaultHeading: 'Create New Vault',
    createVaultDesc: 'First launch detected. Set your local master password (it never leaves your device).',
    changeMasterPwTitle: 'Change Master Password',
    currentMasterPwLabel: 'Current Master Password',
    changeMasterPwBtn: 'Update Master Password',
    changeMasterPwSuccess: 'Master password updated successfully.',
    changeMasterPwError: 'Current password is incorrect or new password is invalid.',
    resetVaultTitle: 'Reset Vault (Erase Local Data)',
    resetVaultDesc: 'Permanently deletes the local encrypted vault file to start fresh.',
    resetVaultBtn: 'Reset Vault',
    resetVaultConfirmBtn: 'Confirm Permanent Reset',
    resetVaultDone: 'Vault reset. Set a new master password to start.',
  },
  es: {
    subtitle: 'Zero-Knowledge · Cifrado Local',
    masterPassword: 'Contraseña Maestra',
    masterPasswordPlaceholder: 'Ingresa tu contraseña maestra',
    unlock: 'Desbloquear',
    unlocking: 'Desbloqueando...',
    createVault: 'Crear Bóveda',
    vaultLockedDefault: 'Bóveda bloqueada. Ingresa tu contraseña maestra para derivar la clave localmente.',
    vaultLockedAuto: 'Bóveda bloqueada automáticamente por inactividad (5 min).',
    vaultLockedManual: 'Bóveda bloqueada y memoria sensible limpiada. Ingresa la contraseña maestra.',
    derivingKey: 'Derivando clave con Argon2id...',
    vaultUnlocked: 'Clave derivada. Bóveda desbloqueada.',
    invalidMasterPwLength: 'Contraseña maestra inválida. Usa al menos 4 caracteres.',
    wrongMasterPw: 'Contraseña maestra incorrecta. Inténtalo de nuevo.',
    authFooter: 'Presiona Enter para desbloquear · Argon2id + XChaCha20-Poly1305',
    recoverWithKey: 'Recuperar con Clave de Recuperación',
    backToUnlock: 'Volver a Contraseña Maestra',
    recoveryKeyLabel: 'Clave de Recuperación (256-bit)',
    recoveryKeyPlaceholder: 'XXXX-XXXX-XXXX-XXXX-...',
    newMasterPwLabel: 'Nueva Contraseña Maestra',
    recoverVaultBtn: 'Recuperar Bóveda y Restablecer Contraseña',
    recoveryInvalid: 'Clave de recuperación inválida o contraseña demasiado corta.',
    recoverySuccess: '¡Bóveda recuperada y nueva contraseña maestra aplicada!',
    recoveryBannerTitle: 'Guarda tu Clave de Recuperación Local (Sin Backdoor)',
    recoveryBannerDesc: 'Esta clave de 256 bits es la única forma de recuperar tu bóveda si olvidas la contraseña maestra. Guárdala en un lugar seguro sin conexión.',
    recoverySavedBtn: 'Ya la guardé de forma segura',
    modeWhite: 'Modo White',
    modeBlack: 'Modo Black',
    synced: 'Bóveda cifrada',
    searchPlaceholder: 'Buscar credenciales (Ctrl+K)',
    audit: 'Auditoría',
    generator: 'Generador',
    export: 'Exportar',
    themes: 'Temas',
    lock: 'Bloquear',
    newCredential: 'Nueva Credencial',
    editCredential: 'Editar Credencial',
    cancelEdit: 'Cancelar edición',
    titleLabel: 'Título',
    usernameLabel: 'Usuario o Correo',
    domainLabel: 'Dominio / Origen',
    passwordLabel: 'Contraseña',
    totpLabel: 'Secreto TOTP (opcional)',
    tagsLabel: 'Etiquetas (separadas por coma)',
    saveCredential: 'Guardar Credencial',
    updateCredential: 'Actualizar Credencial',
    clear: 'Limpiar',
    vaultHeading: 'Bóveda de Credenciales',
    itemSingular: 'elemento',
    itemPlural: 'elementos',
    emptyTitle: 'No se encontraron credenciales',
    emptyHint: 'Agrega tu primera credencial usando el formulario de la izquierda.',
    clearSearch: 'Limpiar búsqueda',
    copyPassword: 'Copiar Contraseña',
    copied: 'Copiado',
    delete: 'Eliminar',
    confirm: 'Confirmar',
    cancel: 'Cancelar',
    closeEsc: 'Cerrar (Esc)',
    themesPanelTitle: 'Apariencia y Temas Personalizados',
    defaultPaletteTitle: 'Paleta Predeterminada (Black or White)',
    defaultPaletteDesc: 'Alterna entre el modo monocromático oscuro (Black) y claro (White).',
    customThemesTitle: 'Temas Personalizados',
    customThemesDesc: 'Ningún tema personalizado configurado aún. Esta área está lista para aplicar nuevos temas personalizados en el futuro.',
    customThemesSlot: 'Espacio de Temas Personalizados (próximamente)',
    generatorPanelTitle: 'Generador Criptográfico de Contraseñas',
    generateNew: 'Generar Nueva',
    useInForm: 'Usar en el Formulario',
    lengthLabel: 'Longitud',
    charsUnit: 'caracteres',
    uppercase: 'Mayúsculas (A–Z)',
    lowercase: 'Minúsculas (a–z)',
    numbers: 'Números (0–9)',
    symbols: 'Símbolos (!@#)',
    excludeAmbiguous: 'Excluir caracteres ambiguos',
    auditPanelTitle: 'Auditoría de Seguridad de la Bóveda',
    totalAnalyzed: 'Total analizado:',
    weakPasswords: 'Contraseñas débiles (< 50 bits):',
    reusedPasswords: 'Contraseñas reutilizadas:',
    noTotp: 'Sin TOTP (2FA):',
    fix: 'Corregir',
    exportPanelTitle: 'Respaldo Cifrado (Zero-Knowledge JSON)',
    exportDesc: 'El contenido siguiente se sella localmente antes de exportar. Tu clave maestra nunca sale del dispositivo.',
    copyJson: 'Copiar JSON',
    jsonCopied: 'JSON Copiado',
    downloadJson: 'Descargar .json',
    requiredFieldsError: 'Completa los campos obligatorios resaltados en rojo.',
    credentialSaved: 'Credencial guardada en la bóveda.',
    credentialUpdated: 'Credencial actualizada correctamente.',
    confirmMasterPassword: 'Confirmar Contraseña Maestra',
    confirmMasterPasswordPlaceholder: 'Repite tu contraseña maestra',
    passwordMismatch: 'Las contraseñas maestras no coinciden.',
    createVaultHeading: 'Crear Nueva Bóveda',
    createVaultDesc: 'Primer inicio detectado. Define tu contraseña maestra local (nunca sale del dispositivo).',
    changeMasterPwTitle: 'Cambiar Contraseña Maestra',
    currentMasterPwLabel: 'Contraseña Maestra Actual',
    changeMasterPwBtn: 'Actualizar Contraseña Maestra',
    changeMasterPwSuccess: 'Contraseña maestra actualizada correctamente.',
    changeMasterPwError: 'Contraseña actual incorrecta o nueva contraseña inválida.',
    resetVaultTitle: 'Restablecer Bóveda (Borrar Datos Locales)',
    resetVaultDesc: 'Elimina permanentemente el archivo cifrado local para empezar de cero.',
    resetVaultBtn: 'Restablecer Bóveda',
    resetVaultConfirmBtn: 'Confirmar Borrado Permanente',
    resetVaultDone: 'Bóveda restablecida. Define una nueva contraseña maestra para comenzar.',
  },
};
