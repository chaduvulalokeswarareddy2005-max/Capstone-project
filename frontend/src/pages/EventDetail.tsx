import { Link, useParams } from "react-router-dom";
import { api, type EventDetail } from "../api/client";
import { BAND_COLOR, BandBadge, ErrorNote, Loading, Meter, PageHeader, ThreatBadge, formatTime, titleCase, useLoad } from "../components/ui";

const FACTORS: Array<{ key: "roleFactor" | "ruleConfidenceFactor" | "assetSensitivityFactor" | "impactFactor"; label: string; weight: number }> = [
  { key: "roleFactor", label: "Role privilege", weight: 0.2 },
  { key: "ruleConfidenceFactor", label: "Rule confidence", weight: 0.3 },
  { key: "assetSensitivityFactor", label: "Asset sensitivity", weight: 0.2 },
  { key: "impactFactor", label: "Operation impact", weight: 0.3 },
];

export function EventDetailPage() {
  const { id } = useParams();
  const { data: event, error, loading } = useLoad(() => api<EventDetail>(`/api/events/${id}`), [id]);

  if (loading && !event) return <Loading />;
  if (!event) return <ErrorNote message={error || "Event not found or backend unavailable."} />;

  const color = BAND_COLOR[event.riskBand ?? "LOW"] ?? "#5b8cff";
  const pct = Math.round((event.riskScore ?? 0) * 100);
  return (
    <>
      <PageHeader title={`${event.operationType ?? "Event"} on ${event.assetName}`} subtitle={`${formatTime(event.eventTime)} · ${event.sourceDatabase}`}>
        <Link to="/events" className="btn ghost" style={{ textDecoration: "none" }}>Back to events</Link>
      </PageHeader>

      <div className="grid grid-2">
        <div className="card">
          <h3>Risk assessment</h3>
          {event.riskScore == null ? <p className="muted">This event has no evaluation result.</p> : (
            <div className="row" style={{ gap: 24, alignItems: "center" }}>
              <div className="gauge" style={{ background: `conic-gradient(${color} ${pct * 3.6}deg, #0b1130 0)` }}>
                <div><span><b>{event.riskScore.toFixed(2)}</b><small>of 1.00</small></span></div>
              </div>
              <div className="stack" style={{ gap: 10 }}>
                <BandBadge band={event.riskBand} />
                <ThreatBadge threat={event.threatClass} />
                <span className="muted">{event.evidenceSufficiency === "SUPPORTED_RULE_MATCH" ? "Rule match" : event.evidenceSufficiency === "NO_INDICATORS_MATCHED" ? "No threat indicators" : "Insufficient evidence"}</span>
              </div>
            </div>
          )}
          <h3 style={{ marginTop: 22 }}>Score breakdown</h3>
          {FACTORS.map((factor) => {
            const value = event[factor.key] ?? 0;
            return (
              <div className="bar-row" key={factor.key} style={{ gridTemplateColumns: "150px 1fr 70px" }}>
                <span>{factor.label} <span className="faint">{factor.weight * 100}%</span></span>
                <Meter value={value} color={color} />
                <span className="n">+{(value * factor.weight).toFixed(2)}</span>
              </div>
            );
          })}
        </div>

        <div className="stack">
          <div className="card">
            <h3>Recommendation</h3>
            <div className="row"><span className="badge info">{event.recommendedAction ? titleCase(event.recommendedAction) : "None"}</span>
              <span className="chip">{event.executed ? "Executed" : "Not executed"}</span></div>
            <p className="muted" style={{ marginTop: 12 }}>{event.rationale ?? "No rationale available."}</p>
          </div>
          <div className="card">
            <h3>Detection</h3>
            <dl className="kv">
              <dt>Rule</dt><dd className="mono">{event.detectionRuleId ?? "—"}</dd>
              <dt>Explanation</dt><dd>{event.detectionExplanation ?? "No rule explanation is available."}</dd>
              <dt>Rule / anomaly / combined</dt><dd>{event.ruleScore ?? "—"} / {event.anomalyScore ?? "—"} / {event.combinedScore ?? "—"}</dd>
              <dt>Version</dt><dd>{event.modelVersion ?? "—"}</dd>
            </dl>
          </div>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginTop: 16 }}>
        <div className="card">
          <h3>Context</h3>
          <dl className="kv">
            <dt>Actor</dt><dd>{event.dbUser} ({event.dbRole})</dd>
            <dt>Database</dt><dd>{event.sourceDatabase}</dd>
            <dt>Asset</dt><dd className="mono">{event.assetName}</dd>
            <dt>Object type</dt><dd>{event.objectType ?? "—"}</dd>
            <dt>Session</dt><dd>{event.sessionId ?? "—"}</dd>
            <dt>Client address</dt><dd>{event.clientAddr ?? "—"}</dd>
            <dt>Source event</dt><dd className="mono">{event.sourceEventId ?? "—"}</dd>
          </dl>
        </div>
        <div className="card">
          <h3>Normalized query</h3>
          <div className="codeblock mono">{event.queryMetadata}</div>
          <p className="faint" style={{ marginTop: 10, fontSize: 12 }}>Literal values are masked before storage.</p>
        </div>
      </div>
    </>
  );
}
