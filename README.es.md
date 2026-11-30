# Pangolin — Gestor de Contraseñas Zero-Knowledge (`v0.1.38`)

[Português (BR)](README.md) · [English](README.en.md) · **Español**

Monorepo de código abierto en **Rust + TypeScript** para un gestor de contraseñas **Zero-Knowledge** multiplataforma con núcleo criptográfico compartido, aplicación de escritorio Tauri v2, extensión de navegador, daemon local y servidor de sincronización.

## Características Principales

- **Arquitectura Zero-Knowledge**: Todo el cifrado y descifrado ocurre localmente en el dispositivo antes de cualquier exportación o sincronización.
- **Criptografía Moderna (`vault-core`)**: **Argon2id** (`64 MiB`, 3 iteraciones, 4 hilos), **HKDF-SHA256**, **XChaCha20-Poly1305** (AEAD) y limpieza automática de memoria (`zeroize`).
- **Clave de Recuperación Local sin Backdoor (256-bit)**: Generada localmente al crear la bóveda para envolver `VaultKey`, permitiendo restablecer la contraseña maestra sin intervención del servidor.
- **Persistencia Cifrada en Disco**: La bóveda de escritorio se guarda cifrada de forma atómica (permisos `0600` en Unix) en el directorio de datos del sistema.
- **Autocompletado**: La extensión abre copias cifradas y comprueba el origen de la pestaña antes de rellenar. Android guarda y rellena credenciales vinculadas al paquete y a los certificados de firma de la aplicación.
- **MFA (TOTP + WebAuthn/FIDO2)**: TOTP RFC 6238 y endpoints de credenciales FIDO2/WebAuthn en `sync-server`.
- **Higiene de Memoria y Bloqueo Rápido**: Limpieza del portapapeles en 20s, bloqueo automático por inactividad (5 min) y `Ctrl+L`.
- **Interfaz Black or White + Área de Temas Personalizados + 3 Idiomas (`PT / EN / ES`)**.

## Inicio Rápido (App de Escritorio)

```bash
cd apps/desktop-app
pnpm install
cargo tauri dev
```

## Seguridad y Documentación

- [Auditoría de Seguridad y Code Review](docs/SECURITY_AUDIT.md)
- [Modelo de Amenazas](docs/threat-model.md)
- [Configuración y migración del servidor](docs/sync-auth.md)
- [Compilación y autocompletado en Android](docs/MOBILE.md)
- [Política de Seguridad](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Licencia

Licencia MIT — consulta [LICENSE](LICENSE).
