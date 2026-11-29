interface PangolinLogoProps {
  size?: number;
  className?: string;
}

export function PangolinLogo({ size = 22, className = '' }: PangolinLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <rect width="32" height="32" rx="8" fill="#3b82f6" />
      <path
        d="M10 22V10M10 10H22M22 10V22M22 22H10"
        stroke="white"
        strokeWidth={2.5}
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
