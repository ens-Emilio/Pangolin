interface PangolinLogoProps {
  size?: number;
  className?: string;
}

export function PangolinLogo({ size = 24, className = '' }: PangolinLogoProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="currentColor"
      role="img"
      aria-label="Ícone de Pangolim Enrolado"
      className={className}
    >
      <path
        fillRule="evenodd"
        d="M19 27c4.5-2.5 10.5-2.5 15 0l8.8 6.2c1 .7.8 2.3-.4 2.7-5.2 1.8-11.8 2-17.8.6-3.8-.9-6.6-4.2-5.6-9.5zm9.5 3.8a1.7 1.7 0 1 0 3.4 0 1.7 1.7 0 1 0-3.4 0z"
      />
      <path d="M9.3 21.4 A25 25 0 0 1 21.4 9.3 L25.2 13.2 L25.7 18.4 A15 15 0 0 0 18.4 25.7 Z" />
      <path d="M23.9 8.4 A25 25 0 0 1 41.0 8.7 L40.8 14.0 L37.4 18.0 A15 15 0 0 0 27.1 17.8 L27.2 12.6 Z" />
      <path d="M43.3 9.7 A25 25 0 0 1 55.0 22.2 L51.0 25.8 L45.8 26.1 A15 15 0 0 0 38.8 18.6 L42.6 15.0 Z" />
      <path d="M55.9 24.7 A25 25 0 0 1 55.0 41.8 L49.7 41.4 L45.8 37.9 A15 15 0 0 0 46.3 27.6 L51.6 27.8 Z" />
      <path d="M53.9 44.1 A25 25 0 0 1 41.0 55.3 L37.5 51.2 L37.4 46.0 A15 15 0 0 0 45.1 39.3 L48.6 43.2 Z" />
      <path d="M38.5 56.1 A25 25 0 0 1 21.4 54.7 L22.0 49.3 L25.7 45.6 A15 15 0 0 0 35.9 46.5 L35.5 51.7 Z" />
      <path d="M19.1 53.4 Q8.5 45.5 10.6 34.3 Q16.5 41.5 24.3 44.9 L20.2 48.2 Z" />
    </svg>
  );
}
