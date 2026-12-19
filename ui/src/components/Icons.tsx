// Inline stroke icons (no icon font, no network). Decorative: aria-hidden.

interface IconProps {
  size?: number;
  color?: string;
  className?: string;
}

function Svg({
  size = 20,
  color = 'currentColor',
  className,
  width = 1.8,
  children,
}: IconProps & { width?: number; children: React.ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={color}
      strokeWidth={width}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
    >
      {children}
    </svg>
  );
}

export function Logo() {
  return (
    <svg width="28" height="20" viewBox="0 0 28 20" aria-hidden="true">
      <rect x="0" y="6" width="4" height="8" rx="1" fill="#3B5BDB" />
      <rect x="6" y="2" width="4" height="16" rx="1" fill="#4C8DFF" />
      <rect x="12" y="0" width="4" height="20" rx="1" fill="#58A6FF" />
      <rect x="18" y="3" width="4" height="14" rx="1" fill="#7AC4FF" />
      <rect x="24" y="7" width="4" height="6" rx="1" fill="#A5D6FF" />
    </svg>
  );
}

export const Check = (p: IconProps) => (
  <Svg {...p} width={2.2}>
    <path d="M5 12l5 5L20 7" />
  </Svg>
);
export const Spinner = (p: IconProps) => (
  <Svg {...p} width={2.2} className="spin">
    <path d="M12 3a9 9 0 1 1-9 9" />
  </Svg>
);
export const Circle = (p: IconProps) => (
  <Svg {...p} width={2}>
    <circle cx="12" cy="12" r="8" />
  </Svg>
);
export const Lock = (p: IconProps) => (
  <Svg {...p} width={2}>
    <rect x="5" y="11" width="14" height="10" rx="2" />
    <path d="M8 11V7a4 4 0 0 1 8 0v4" />
  </Svg>
);
export const Shield = (p: IconProps) => (
  <Svg {...p}>
    <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z" />
  </Svg>
);
export const ShieldAlert = (p: IconProps) => (
  <Svg {...p}>
    <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z" />
    <path d="M12 9v4M12 16h.01" />
  </Svg>
);
export const Clipboard = (p: IconProps) => (
  <Svg {...p}>
    <rect x="8" y="3" width="8" height="4" rx="1" />
    <path d="M16 5h2a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h2" />
  </Svg>
);
export const Monitor = (p: IconProps) => (
  <Svg {...p}>
    <rect x="3" y="4" width="18" height="12" rx="2" />
    <path d="M8 20h8M12 16v4" />
  </Svg>
);
export const Mic = (p: IconProps) => (
  <Svg {...p}>
    <rect x="9" y="3" width="6" height="11" rx="3" />
    <path d="M5 11a7 7 0 0 0 14 0M12 18v3" />
  </Svg>
);
export const MicOff = (p: IconProps) => (
  <Svg {...p}>
    <rect x="9" y="3" width="6" height="11" rx="3" />
    <path d="M5 11a7 7 0 0 0 14 0M12 18v3M4 4l16 16" />
  </Svg>
);
export const Speaker = (p: IconProps) => (
  <Svg {...p}>
    <path d="M4 9v6h4l5 4V5L8 9z" />
    <path d="M16 9a4 4 0 0 1 0 6" />
  </Svg>
);
export const SpeakerOff = (p: IconProps) => (
  <Svg {...p}>
    <path d="M4 9v6h4l5 4V5L8 9z" />
    <path d="M17 10l4 4M21 10l-4 4" />
  </Svg>
);
export const MonitorOff = (p: IconProps) => (
  <Svg {...p}>
    <rect x="3" y="4" width="18" height="12" rx="2" />
    <path d="M8 20h8M12 16v4M4 4l16 12" />
  </Svg>
);
export const MonitorSwap = (p: IconProps) => (
  <Svg {...p}>
    <rect x="2" y="5" width="12" height="9" rx="1.5" />
    <rect x="10" y="10" width="12" height="9" rx="1.5" />
    <path d="M6 19h4M17 3l2 2-2 2M19 5h-5" />
  </Svg>
);
export const Copy = (p: IconProps) => (
  <Svg {...p}>
    <rect x="9" y="9" width="11" height="11" rx="2" />
    <path d="M5 15V5a2 2 0 0 1 2-2h8" />
  </Svg>
);
export const Person = (p: IconProps) => (
  <Svg {...p}>
    <circle cx="12" cy="8" r="4" />
    <path d="M4 20a8 8 0 0 1 16 0" />
  </Svg>
);
export const Search = (p: IconProps) => (
  <Svg {...p}>
    <circle cx="11" cy="11" r="7" />
    <path d="M21 21l-4.3-4.3" />
  </Svg>
);
export const ListCheck = (p: IconProps) => (
  <Svg {...p}>
    <path d="M9 11l3 3L22 4" />
    <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" />
  </Svg>
);
export const Chat = (p: IconProps) => (
  <Svg {...p}>
    <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
  </Svg>
);
export const Info = (p: IconProps) => (
  <Svg {...p}>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v6M12 7.5h.01" />
  </Svg>
);
export const Clock = (p: IconProps) => (
  <Svg {...p} width={2}>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 7v5l3 2" />
  </Svg>
);
export const Warning = (p: IconProps) => (
  <Svg {...p} width={2}>
    <path d="M12 3l10 18H2z" />
    <path d="M12 10v5M12 18h.01" />
  </Svg>
);
export const Cross = (p: IconProps) => (
  <Svg {...p}>
    <circle cx="12" cy="12" r="9" />
    <path d="M8 8l8 8M16 8l-8 8" />
  </Svg>
);
export const Download = (p: IconProps) => (
  <Svg {...p}>
    <path d="M12 3v12M7 10l5 5 5-5" />
    <path d="M4 19h16" />
  </Svg>
);
export const Send = (p: IconProps) => (
  <Svg {...p} width={2}>
    <path d="M4 12l16-8-6 16-2-6z" />
  </Svg>
);
export function RecordingDot({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="6" fill="#E3A21A" />
    </svg>
  );
}
