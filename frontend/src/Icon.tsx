// A small set of line icons, drawn inline so the app needs no icon library.

const PATHS = {
  home: "M3 10.5 12 3l9 7.5V21a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z",
  vault: "M5 11h14v10H5z M8 11V7a4 4 0 0 1 8 0v4 M12 15v2",
  engine: "M6 6h12v12H6z M9 9h6v6H9z M9 2v2M15 2v2M9 20v2M15 20v2M2 9h2M2 15h2M20 9h2M20 15h2",
  simulator: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z M12 3v4M12 17v4M3 12h4M17 12h4",
  gate: "M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z m-3 9 2.2 2.2L15.5 10",
  reports: "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z M14 3v5h5 M9 13h6 M9 17h6",
  certificates: "M12 15a6 6 0 1 0 0-12 6 6 0 0 0 0 12z M8.5 14 7 22l5-3 5 3-1.5-8",
  provenance: "M12 3l2.5 1.8 3-.2.9 2.9 2.4 1.8-1 2.8 1 2.8-2.4 1.8-.9 2.9-3-.2L12 21l-2.5-1.8-3 .2-.9-2.9-2.4-1.8 1-2.8-1-2.8 2.4-1.8.9-2.9 3 .2z m-3 9 2 2 4-4",
  monitoring: "M3 12h4l3 8 4-16 3 8h4",
  import: "M12 3v12 M7 10l5 5 5-5 M4 17v3h16v-3",
  library: "M4 4h4v16H4z M10 4h4v16h-4z M16.5 5.5l3.8-1 3 14.5-3.8 1z",
  // The agents
  orchestrator: "M4 4h6v6H4z M14 14h6v6h-6z M10 7h4a3 3 0 0 1 3 3v4",
  researcher: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z m10 2-4.3-4.3",
  generator: "M13 2 4 14h7l-1 8 9-12h-7z",
  builder: "M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z",
  verifier: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z m-12.5.5 2.5 2.5 4.5-5",
  remediation: "M3 12a9 9 0 0 1 15-6.7L21 8 M21 3v5h-5 M21 12a9 9 0 0 1-15 6.7L3 16 M3 21v-5h5",
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg
      className="icon"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
