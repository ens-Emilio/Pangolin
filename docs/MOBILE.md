# Pangolin Android

O Android usa a Activity do Tauri e o mesmo cofre criptografado do desktop. O app grava o arquivo no diretório privado do Android. O build estático da interface exige o backend nativo para criar e abrir cofres.

## Build local

Instale JDK 21, Android SDK 36 e NDK 27.2.12479018. Configure `ANDROID_HOME` e `NDK_HOME` com os caminhos da instalação.

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install tauri-cli --version 2.12.4 --locked
cd apps/desktop-app
pnpm install --frozen-lockfile
cargo tauri android build --ci --debug --apk --target aarch64 x86_64 -- --locked
```

O APK fica em `apps/desktop-app/src-tauri/gen/android/app/build/outputs/apk`. O CI gera um APK de depuração para ARM64 e x86_64.

## Cofre e preenchimento

1. Crie um cofre na interface do Pangolin e habilite o Pangolin como serviço de preenchimento automático do Android.
2. Com o cofre desbloqueado, entre em um aplicativo e aceite a proposta de salvar do Android.
3. Na próxima entrada, escolha a opção Pangolin, confirme o aplicativo e selecione o login. Caso a sessão tenha expirado, use a senha mestra.

As credenciais de preenchimento do Android ficam vinculadas ao pacote e aos certificados de assinatura do aplicativo. O Pangolin oferece preenchimento para aplicativos que o Android permite consultar, incluindo os que aparecem no launcher. Quando o Android informa um domínio web, ele também integra esse vínculo. Para reutilizar credenciais web já importadas, use a extensão de navegador em um navegador que a suporte. O Android guarda os logins novos no mesmo cofre acessível pela interface do Pangolin.
