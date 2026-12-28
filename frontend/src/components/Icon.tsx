const PATHS = {
  check: "M5 12.5l4.5 4.5L19 7.5", cross: "M7 7l10 10M17 7L7 17", alert: "M12 6v7.5M12 17.5v.5",
  open: "M12 7a5 5 0 100 10 5 5 0 000-10z", laptop: "M6 6h12v9H6zM3 18h18", mail: "M4 7h16v11H4zM4 8l8 6 8-6",
  home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z", plus: "M12 5v14M5 12h14", flask: "M9 4h6M10 4v6l-5 9h14l-5-9V4", chart: "M5 20V10M12 20V4M19 20v-7",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01", people: "M9 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM3 20c0-3.5 2.5-6 6-6s6 2.5 6 6M16 4.5a3.5 3.5 0 010 6.5M18 14.5c2 .8 3 2.8 3 5.5",
  help: "M12 21a9 9 0 100-18 9 9 0 000 18zM9.5 9.5a2.5 2.5 0 114 2c-1 .7-1.5 1.200-1.500 2.500M12 17v.01", user: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21c0-4 3.500-7 8-7s8 3 8 7",
  stop: "M5 5h14v14H5zM9 9h6v6H9z", menu: "M4 7h16M4 12h16M4 17h16", right: "M9 6l6 6-6 6",
  gear: "M4 8h9M17 8h3M4 16h3M11 16h9M15 6v4M9 14v4",
};
export function Icon({ name, className = "size-4" }: { name: keyof typeof PATHS; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden className={`shrink-0 ${className}`} fill="none" stroke="currentColor"
      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d={PATHS[name]} /></svg>
  );
}
