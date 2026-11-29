import { calculateEntropyBits } from '../utils/pangolin';

interface EntropyMeterProps {
  password: string;
}

export function EntropyMeter({ password }: EntropyMeterProps) {
  const bits = calculateEntropyBits(password);

  const levels = [
    { max: 28, label: 'Muito Fraco', color: 'var(--danger)' },
    { max: 36, label: 'Fraco', color: 'var(--danger)' },
    { max: 60, label: 'Médio', color: 'var(--warning)' },
    { max: 72, label: 'Forte', color: 'var(--success)' },
    { max: Infinity, label: 'Muito Forte', color: 'var(--success)' },
  ];

  const level = levels.find(l => bits <= l.max) || levels[levels.length - 1];
  const pct = Math.min(100, (bits / 80) * 100);

  if (bits === 0) return null;

  return (
    <div className="pangolin-glass-well rounded-[8px] p-3">
      <div className="flex items-center justify-between text-[0.75rem] mb-1.5">
        <span className="text-[#9aa3b2]">Força da senha</span>
        <span className="font-pangolin-mono font-semibold" style={{ color: level.color }}>{level.label}</span>
      </div>
      <div className="h-1.5 rounded-full" style={{ background: 'rgba(255,255,255,0.1)', overflow: 'hidden' }}>
        <div style={{ width: `${pct}%`, height: '100%', background: level.color, transition: 'width 200ms ease, background 200ms ease' }} />
      </div>
      <div className="flex justify-between text-[0.7rem] text-[#9aa3b2] mt-1 font-pangolin-mono">
        <span>{bits} bits</span>
        <span>{Math.round(pct)}%</span>
      </div>
    </div>
  );
}
