# Pangolin — Zero-Knowledge Password Manager (`v0.1.38`)

[Português (BR)](README.md) · **English** · [Español](README.es.md)

Open-source **Rust + TypeScript** monorepo for a cross-platform **Zero-Knowledge** password manager with a shared cryptographic core, Tauri v2 desktop app, browser extension, local daemon, and sync server.

## Key Features

- **Zero-Knowledge Architecture**: All encryption and decryption happen locally on-device before any export or sync.
- **Modern Cryptography (`vault-core`)**: **Argon2id** (`64 MiB`, 3 iterations, 4 threads), **HKDF-SHA256**, **XChaCha20-Poly1305** (AEAD), and automatic memory zeroization (`zeroize`).
- **Backdoor-Free Local Recovery Key (256-bit)**: Generated locally on vault creation to wrap `VaultKey`, allowing master password rotation without server knowledge.
- **Encrypted Disk Persistence**: Desktop vault is atomically persisted encrypted (`0600` permissions on Unix) in the OS app data directory.
- **Autofill**: The browser extension opens encrypted backups and checks the tab origin before filling. Android saves and fills logins associated with the app's package and signing certificates.
- **MFA (TOTP + WebAuthn/FIDO2)**: RFC 6238 TOTP and FIDO2/WebAuthn hardware key credential endpoints in `sync-server`.
- **Memory Hygiene & Fast Auto-Lock**: 20s clipboard auto-clear, 5-minute inactivity auto-lock, and `Ctrl+L` instant lock.
- **Monochrome Black or White UI + Custom Themes Area + 3 Languages (`PT / EN / ES`)**.

## Quick Start (Desktop App)

```bash
cd apps/desktop-app
pnpm install
cargo tauri dev
```

## Security & Documentation

- [Security Audit & Code Review](docs/SECURITY_AUDIT.md)
- [Threat Model](docs/threat-model.md)
- [Server setup and migration](docs/sync-auth.md)
- [Android build and autofill](docs/MOBILE.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

MIT License — see [LICENSE](LICENSE).
