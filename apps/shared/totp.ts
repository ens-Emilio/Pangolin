const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/[\s=-]/g, '').toUpperCase();
  const bytes = new Uint8Array(Math.floor(normalized.length * 5 / 8));
  let accumulator = 0;
  let bits = 0;
  let offset = 0;
  for (const character of normalized) {
    const digit = BASE32.indexOf(character);
    if (digit < 0) throw new Error('Invalid Base32 TOTP secret');
    accumulator = (accumulator << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[offset++] = accumulator >>> bits;
      accumulator &= (1 << bits) - 1;
    }
  }
  if (offset === 0 || bits >= 5 || accumulator !== 0) {
    throw new Error('Invalid Base32 TOTP secret');
  }
  return bytes;
}

export async function formatTotpCode(secret: string, nowMs: number) {
  const seconds = Math.floor(nowMs / 1000);
  const remainingSec = 30 - seconds % 30;
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(seconds / 30)));
  const key = await crypto.subtle.importKey(
    'raw', decodeBase32(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign'],
  );
  const hmac = new DataView(await crypto.subtle.sign('HMAC', key, counter.buffer));
  const offset = hmac.getUint8(hmac.byteLength - 1) & 15;
  const code = String((hmac.getUint32(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
  return { code: code.slice(0, 3) + ' ' + code.slice(3), remainingSec };
}
