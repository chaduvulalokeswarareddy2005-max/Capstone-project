import { Link } from "react-router-dom";
import { api, type Connector, type EventSummary } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EventTable } from "../components/EventTable";
import { BAND_COLOR, BandBadge, ErrorNote, Icon, Loading, Meter, PageHeader, THREAT_CLASSES, THREAT_COLOR, ThreatBadge, formatTime, threatPriority, timeAgo, titleCase, useLoad } from "../components/ui";

type Snapshot = { events: EventSummary[]; alerts: EventSummary[]; connectors: Connector[] };

function Kpi({ label, value, hint, icon, tone = "" }: { label: string; value: string | number; hint: string; icon: string; tone?: string }) {
  return (
    <div className={`card kpi ${tone}`}>
      <div className="ico"><Icon name={icon} /></div>
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      <div className="hint">{hint}</div>
    </div>
  );
}

function hourlyBuckets(events: EventSummary[]): { count: number; hot: number; label: string }[] {
  const now = Date.now();
  const buckets = Array.from({ length: 24 }, (_, index) => ({ count: 0, hot: 0, label: `${23 - index}h` }));
  for (const event of events) {
    const age = Math.floor((now - new Date(event.eventTime).getTime()) / 3_600_000);
    if (age >= 0 && age < 24) {
      const bucket = buckets[23 - age];
      bucket.count += 1;
      if (event.threatClass && event.threatClass !== "UNKNOWN" && event.threatClass !== "BENIGN") bucket.hot += 1;
    }
  }
  return buckets;
}

export function OverviewPage() {
  const { activeOrganizationId } = useAuth();
  const { data, error, loading } = useLoad<Snapshot>(async () => {
    const [events, alerts, connectors] = await Promise.all([
      api<EventSummary[]>("/api/events"),
      api<EventSummary[]>("/api/alerts"),
      activeOrganizationId ? api<Connector[]>(`/api/organizations/${activeOrganizationId}/connectors`).catch(() => []) : Promise.resolve([]),
    ]);
    return { events, alerts, connectors };
  }, [activeOrganizationId]);

  if (loading && !data) return <Loading />;
  if (!data) return <ErrorNote message={error || "Could not load the overview."} />;

  const { events, alerts, connectors } = data;
  const elevated = alerts.filter((event) => event.riskBand === "HIGH" || event.riskBand === "CRITICAL");
  const healthy = connectors.filter((connector) => connector.healthStatus === "MONITORING" || connector.healthStatus === "CONNECTED");
  const priority = [...alerts]
    .sort((a, b) =>
      threatPriority(a.threatClass) - threatPriority(b.threatClass)
      || (b.riskScore ?? 0) - (a.riskScore ?? 0)
      || b.eventTime.localeCompare(a.eventTime))
    .slice(0, 5);
  const counts = events.reduce<Record<string, number>>((acc, event) => {
    const key = event.threatClass ?? "UNKNOWN";
    acc[key] = (acc[key] ?? 0) + 1;
    return acc;
  }, {});
  const classes: Array<[string, number]> = [...THREAT_CLASSES, "UNKNOWN"].map((name) => [name, counts[name] ?? 0]);
  const bands = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((band) => ({ band, count: events.filter((event) => event.riskBand === band).length }));
  const buckets = hourlyBuckets(events);
  const peak = Math.max(1, ...buckets.map((bucket) => bucket.count));

  return (
    <>
      <PageHeader title="Security overview" subtitle="Live view of monitored database activity, alerts and connector health." />
      <ErrorNote message={error} />
      <div className="grid grid-kpi">
        <Kpi label="Events monitored" value={events.length} hint="Latest 500 events" icon="events" />
        <Kpi label="Active alerts" value={alerts.length} hint="Supported rule matches" icon="alerts" tone={alerts.length ? "warn" : "ok"} />
        <Kpi label="High / critical" value={elevated.length} hint="Need analyst review" icon="shield" tone={elevated.length ? "danger" : "ok"} />
        <Kpi label="Connectors healthy" value={`${healthy.length}/${connectors.length}`} hint={connectors.length - healthy.length > 0 ? `${connectors.length - healthy.length} need attention` : "All reporting"} icon="plug" tone={healthy.length === connectors.length ? "ok" : "warn"} />
      </div>

      <div className="grid grid-main" style={{ marginTop: 16 }}>
        <div className="card">
          <h3>Activity · last 24 hours <span className="faint">{events.length ? "red = alert" : ""}</span></h3>
          <div className="spark" role="img" aria-label="Events per hour over the last 24 hours">
            {buckets.map((bucket, index) => (
              <div key={index} className={bucket.hot ? "hot" : ""} style={{ height: `${(bucket.count / peak) * 100}%` }} title={`${bucket.count} events, ${bucket.hot} alerts`} />
            ))}
          </div>
          <div className="spark-axis"><span>24h ago</span><span>12h</span><span>now</span></div>
        </div>
        <div className="card">
          <h3>Priority queue</h3>
          {priority.length === 0 ? <p className="muted">No alerts need attention.</p> : (
            <div className="list">
              {priority.map((event, index) => (
                <Link key={event.id} to={`/events/${event.id}`} className="list-item" style={{ color: "inherit", textDecoration: "none" }}>
                  <div className="rank">{index + 1}</div>
                  <div className="grow">
                    <div className="t">{event.operationType} · {event.assetName}</div>
                    <div className="faint">{event.dbUser} · {timeAgo(event.eventTime)}</div>
                  </div>
                  <ThreatBadge threat={event.threatClass} />
                  <BandBadge band={event.riskBand} />
                </Link>
              ))}
            </div>
          )}
          <p className="faint" style={{ marginTop: 10, fontSize: 12 }}>Ranked by threat priority (SQLi / NoSQLi / Privilege &gt; Abnormal), risk score, then recency.</p>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginTop: 16 }}>
        <div className="card">
          <h3>Threat classification</h3>
          {classes.map(([name, count]) => (
            <div className="bar-row" key={name}>
              <span><ThreatBadge threat={name} /></span>
              <Meter value={events.length ? count / events.length : 0} color={THREAT_COLOR[name]} />
              <span className="n">{count}</span>
            </div>
          ))}
        </div>
        <div className="card">
          <h3>Risk levels</h3>
          {bands.map(({ band, count }) => (
            <div className="bar-row" key={band}>
              <span>{titleCase(band)}</span>
              <Meter value={events.length ? count / events.length : 0} color={BAND_COLOR[band]} />
              <span className="n">{count}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="card flush" style={{ marginTop: 16 }}>
        <h3 style={{ padding: "16px 20px 12px" }}>Latest events <Link to="/events">View all</Link></h3>
        <EventTable rows={events.slice(0, 6)} compact />
      </div>
      <p className="faint" style={{ marginTop: 14, fontSize: 12 }}>Last event {events[0] ? formatTime(events[0].eventTime) : "—"}</p>
    </>
  );
}
