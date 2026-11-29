import { estimateCrackTime, getStrengthInfo } from '../utils/pangolin';

interface EntropyMeterProps {
  bits: number;
  showBits?: boolean;
}

export function EntropyMeter({ bits, showBits = true }: EntropyMeterProps) {
  const info = getStrengthInfo(bits);

  return (
    <div className="flex flex-col gap-1.5" aria-label={`Força da senha: ${info.label}, ${bits} bits`}>
      <div className="grid grid-cols-4 gap-1.5">
        {[1, 2, 3, 4].map((idx) => {
          const active = idx <= info.segments;
          return (
            <div
              key={idx}
              style={{
                height: '4px',
                borderRadius: '2px',
                backgroundColor: active ? info.colorVar : 'var(--border)',
              }}
            />
          );
        })}
      </div>
      <div className="flex items-center justify-between text-[0.75rem] leading-[1.4]">
        <span style={{ color: info.colorVar }} className="font-medium">
          {info.label}
        </span>
        {showBits && (
          <span className="font-pangolin-mono text-[var(--muted)]">
            {bits} bits · {estimateCrackTime(bits)}
          </span>
        )}
      </div>
    </div>
  );
}
