import { useEffect, useState, type ReactNode } from "react";

const ICONS: Record<string, string> = {
  overview: "M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z",
  events: "M4 6h16M4 12h16M4 18h10",
  alerts: "M12 3 2 20h20L12 3zm0 6v5m0 3v.5",
  database: "M12 3c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3zm8 3v6c0 1.7-3.6 3-8 3s-8-1.3-8-3V6m16 6v6c0 1.7-3.6 3-8 3s-8-1.3-8-3v-6",
  audit: "M9 4h6l4 4v12H5V4h4zm0 9h6m-6 4h6",
  retention: "M12 8v5l3 2M21 12a9 9 0 1 1-3-6.7M21 4v5h-5",
  shield: "M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5l-8-3zm-3 10 2 2 4-4",
  logout: "M15 7V4H4v16h11v-3m-4-5h10m-3-3 3 3-3 3",
  check: "M5 12l4 4 10-10",
  plug: "M9 3v5m6-5v5M7 8h10v4a5 5 0 0 1-10 0V8zm5 9v4",
  bell: "M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0",
};

export function Icon({ name, size = 18 }: { name: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={ICONS[name] ?? ICONS.shield} />
    </svg>
  );
}

export function useLoad<T>(loader: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true);
    loader()
      .then((value) => { if (active) { setData(value); setError(""); } })
      .catch((reason: unknown) => { if (active) setError(reason instanceof Error ? reason.message : "Request failed"); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, error, loading, reload: () => setTick((value) => value + 1) };
}

export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: string; children?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h2>{title}</h2>
        {subtitle ? <p>{subtitle}</p> : null}
      </div>
      {children ? <div className="row">{children}</div> : null}
    </div>
  );
}

export function Loading() {
  return (
    <div className="card" aria-busy="true">
      <div className="skeleton" style={{ width: "40%" }} />
      <div className="skeleton" />
      <div className="skeleton" style={{ width: "80%" }} />
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <b>{title}</b>
      {children}
    </div>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return message ? <div className="notice error" role="alert">{message}</div> : null;
}

export function threatTone(threat: string | null): string {
  if (!threat) return "neutral";
  if (threat === "BENIGN") return "ok";
  if (threat === "UNKNOWN") return "neutral";
  if (threat === "ABNORMAL_QUERY") return "warn";
  if (threat === "NOSQL_INJECTION") return "purple";
  if (threat === "PRIVILEGE_ABUSE") return "orange";
  return "danger";
}
export const THREAT_CLASSES = ["SQL_INJECTION", "NOSQL_INJECTION", "PRIVILEGE_ABUSE", "ABNORMAL_QUERY", "BENIGN"] as const;
export const THREAT_COLOR: Record<string, string> = {
  SQL_INJECTION: "#ff4d6d", NOSQL_INJECTION: "#c084fc", PRIVILEGE_ABUSE: "#fb923c", ABNORMAL_QUERY: "#fbbf24", BENIGN: "#34d399", UNKNOWN: "#5f6c96",
};
export function threatPriority(threat: string | null): number {
  switch (threat) {
    case "SQL_INJECTION": return 0;
    case "NOSQL_INJECTION": return 1;
    case "PRIVILEGE_ABUSE": return 2;
    case "ABNORMAL_QUERY": return 3;
    default: return 4;
  }
}
export function ThreatBadge({ threat }: { threat: string | null }) {
  return <span className={`badge ${threatTone(threat)}`}>{threat ?? "NOT EVALUATED"}</span>;
}

export const BAND_COLOR: Record<string, string> = { LOW: "#34d399", MEDIUM: "#fbbf24", HIGH: "#fb923c", CRITICAL: "#ff4d6d" };
export function BandBadge({ band }: { band: string | null }) {
  if (!band) return <span className="faint">—</span>;
  const tone = band === "LOW" ? "ok" : band === "MEDIUM" ? "warn" : band === "HIGH" ? "danger" : "crit";
  return <span className={`badge ${tone}`}>{band[0] + band.slice(1).toLowerCase()}</span>;
}

export function RiskMeter({ score, band }: { score: number | null; band: string | null }) {
  if (score == null) return <span className="faint">—</span>;
  const color = BAND_COLOR[band ?? "LOW"] ?? "#5b8cff";
  return (
    <div className="score">
      <b>{score.toFixed(2)}</b>
      <div className="meter"><i style={{ width: `${Math.min(100, Math.max(2, score * 100))}%`, background: color }} /></div>
    </div>
  );
}

export function Meter({ value, color = "var(--accent)" }: { value: number; color?: string }) {
  return <div className="meter"><i style={{ width: `${Math.min(100, Math.max(0, value * 100))}%`, background: color }} /></div>;
}

export function formatTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
export function timeAgo(iso: string): string {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}
export function titleCase(value: string): string {
  return value.toLowerCase().split("_").map((part) => part[0]?.toUpperCase() + part.slice(1)).join(" ");
}
