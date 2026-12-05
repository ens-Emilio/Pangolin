import type { LoginSuggestion } from './vaultMessages';

export const NATIVE_HOST_NAME = 'org.pangolin.vault';

type NativeRequest =
  | { type: 'status' }
  | { type: 'lock' }
  | { type: 'unlock'; master_password: string }
  | { type: 'list_for_origin'; origin: string }
  | { type: 'get_credentials'; item_id: string; origin: string };

type NativeResponse =
  | { type: 'status'; unlocked: boolean }
  | { type: 'ok' }
  | { type: 'items'; items: Array<{ id: string; title: string; kind?: string; has_totp?: boolean }> }
  | { type: 'credentials'; username: string; password: string }
  | { type: 'error'; message: string };

async function sendNative(request: NativeRequest): Promise<NativeResponse> {
  if (!chrome.runtime.sendNativeMessage) {
    throw new Error('Native Messaging não disponível neste navegador');
  }
  try {
    const response = (await chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, request)) as NativeResponse | undefined;
    if (!response) throw new Error('Daemon Pangolin não respondeu');
    if (response.type === 'error') throw new Error(response.message);
    return response;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes('Specified native messaging host not found') || message.includes('Access to the specified native messaging host is forbidden')) {
      throw new Error('Daemon Pangolin (org.pangolin.vault) não instalado ou não autorizado');
    }
    throw error;
  }
}

export async function nativeStatus(): Promise<{ unlocked: boolean }> {
  const res = await sendNative({ type: 'status' });
  if (res.type !== 'status') throw new Error('Resposta inesperada do daemon');
  return { unlocked: res.unlocked };
}

export async function nativeUnlock(masterPassword: string): Promise<void> {
  await sendNative({ type: 'unlock', master_password: masterPassword });
}

export async function nativeLock(): Promise<void> {
  await sendNative({ type: 'lock' });
}

export async function nativeListForOrigin(origin: string): Promise<LoginSuggestion[]> {
  const res = await sendNative({ type: 'list_for_origin', origin });
  if (res.type !== 'items') throw new Error('Resposta inesperada do daemon');
  return res.items
    .filter((item) => !item.kind || item.kind === 'login')
    .map((item) => ({
      id: item.id,
      title: item.title,
      hasTotp: Boolean(item.has_totp),
    }));
}

export async function nativeGetCredentials(itemId: string, origin: string): Promise<{ username: string; password: string }> {
  const res = await sendNative({ type: 'get_credentials', item_id: itemId, origin });
  if (res.type !== 'credentials') throw new Error('Resposta inesperada do daemon');
  return { username: res.username, password: res.password };
}
