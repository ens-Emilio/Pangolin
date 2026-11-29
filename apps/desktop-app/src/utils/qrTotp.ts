// Feature #49: TOTP QR Code Reader (image upload / screen capture via BarcodeDetector API)

export interface ParsedOtpAuth {
  secret: string;
  issuer?: string;
  account?: string;
}

export function parseOtpAuthUri(uri: string): ParsedOtpAuth | null {
  try {
    const url = new URL(uri.trim());
    if (url.protocol !== 'otpauth:') return null;
    const secret = url.searchParams.get('secret');
    if (!secret) return null;
    const issuer = url.searchParams.get('issuer') ?? undefined;
    const account = decodeURIComponent(url.pathname.replace(/^\/totp\//, '')) || undefined;
    return { secret: secret.replace(/\s+/g, '').toUpperCase(), issuer, account };
  } catch {
    return null;
  }
}

export async function decodeQrTotpFromFile(file: File): Promise<ParsedOtpAuth | null> {
  const Detector = (globalThis as unknown as {
    BarcodeDetector?: new (opts: { formats: string[] }) => {
      detect: (source: ImageBitmap) => Promise<Array<{ rawValue: string }>>;
    };
  }).BarcodeDetector;

  if (!Detector) {
    throw new Error('BarcodeDetector API is not available in this WebView');
  }

  const bitmap = await createImageBitmap(file);
  try {
    const detector = new Detector({ formats: ['qr_code'] });
    const codes = await detector.detect(bitmap);
    for (const code of codes) {
      const parsed = parseOtpAuthUri(code.rawValue);
      if (parsed) return parsed;
    }
    return null;
  } finally {
    bitmap.close();
  }
}
