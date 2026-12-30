import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type BlocklistResponse, type EventDetail } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { BAND_COLOR, BandBadge, ErrorNote, Loading, Meter, PageHeader, ThreatBadge, formatTime, titleCase, useLoad } from "../components/ui";

const FACTORS: Array<{ key: "roleFactor" | "ruleConfidenceFactor" | "assetSensitivityFactor" | "impactFactor"; label: string; weight: number }> = [
  { key: "roleFactor", label: "Role privilege", weight: 0.2 },
  { key: "ruleConfidenceFactor", label: "Rule confidence", weight: 0.3 },
  { key: "assetSensitivityFactor", label: "Asset sensitivity", weight: 0.2 },
  { key: "impactFactor", label: "Operation impact", weight: 0.3 },
];

export function EventDetailPage() {
  const { id } = useParams();
  const { organizations, activeOrganizationId } = useAuth();
  const organization = organizations.find((item) => item.organizationId === activeOrganizationId);
  const isAdmin = organization?.role === "OWNER" || organization?.role === "ADMIN";
  const { data: event, error, loading, reload } = useLoad(() => api<EventDetail>(`/api/events/${id}`), [id]);
  const { data: blocklist, reload: reloadBlocklist } = useLoad(
    () => (activeOrganizationId
      ? api<BlocklistResponse>(`/api/organizations/${activeOrganizationId}/blocklist`).catch(() => null)
      : Promise.resolve(null)),
    [activeOrganizationId, id],
  );
  const [blockMessage, setBlockMessage] = useState("");
  const [blockError, setBlockError] = useState("");
  const [busy, setBusy] = useState(false);

  async function blockTarget(targetType: "USER" | "IP" | "QUERY", targetValue: string) {
    if (!activeOrganizationId || !targetValue) return;
    setBusy(true);
    setBlockError("");
    setBlockMessage("");
    try {
      await api(`/api/organizations/${activeOrganizationId}/blocklist`, {
        method: "POST",
        body: JSON.stringify({
          targetType,
          targetValue,
          reason: `Blocked from event ${event?.detectionRuleId ?? id}`,
        }),
      });
      setBlockMessage(`${targetType} rule added to organization blocklist.`);
      reload();
      reloadBlocklist();
    } catch (reason) {
      setBlockError(reason instanceof Error ? reason.message : "Could not add block rule.");
    } finally {
      setBusy(false);
    }
  }

  async function unblockTarget(targetType: "USER" | "IP" | "QUERY", targetValue: string) {
    if (!activeOrganizationId || !targetValue) return;
    setBusy(true);
    setBlockError("");
    setBlockMessage("");
    try {
      await api(`/api/organizations/${activeOrganizationId}/blocklist/unblock-target`, {
        method: "POST",
        body: JSON.stringify({ targetType, targetValue }),
      });
      setBlockMessage(`${targetType} unblocked and recorded in audit trail.`);
      reload();
      reloadBlocklist();
    } catch (reason) {
      setBlockError(reason instanceof Error ? reason.message : "Could not remove block rule.");
    } finally {
      setBusy(false);
    }
  }

  if (loading && !event) return <Loading />;
  if (!event) return <ErrorNote message={error || "Event not found or backend unavailable."} />;

  const activeItems = (blocklist?.items ?? []).filter((item) => item.active);
  const userBlocked = activeItems.some((item) => item.targetType === "USER" && item.targetValue.toLowerCase() === event.dbUser.toLowerCase());
  const ipBlocked = Boolean(event.clientAddr) && activeItems.some((item) => item.targetType === "IP" && item.targetValue.toLowerCase() === event.clientAddr!.toLowerCase());
  const normalizedSnippet = event.queryMetadata.trim().replace(/\s+/g, " ").slice(0, 128).toLowerCase();
  const queryBlocked = Boolean(normalizedSnippet) && activeItems.some((item) => item.targetType === "QUERY" && item.targetValue.toLowerCase() === normalizedSnippet);
  const color = BAND_COLOR[event.riskBand ?? "LOW"] ?? "#5b8cff";
  const pct = Math.round((event.riskScore ?? 0) * 100);
  return (
    <>
      <PageHeader title={`${event.operationType ?? "Event"} on ${event.assetName}`} subtitle={`${formatTime(event.eventTime)} · ${event.sourceDatabase}`}>
        <Link to="/events" className="btn ghost" style={{ textDecoration: "none" }}>Back to events</Link>
      </PageHeader>
      {blockError ? <ErrorNote message={blockError} /> : null}
      {blockMessage ? <div className="notice ok" role="status">{blockMessage}</div> : null}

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
            <h3>Response</h3>
            <div className="row">
              <span className={`badge ${event.executed ? "crit" : "info"}`}>
                {event.recommendedAction ? titleCase(event.recommendedAction) : "None"}
              </span>
              <span
                className={`chip ${event.executed ? "ok" : ""}`}
                title={event.executed ? "Recorded in the IDSF control plane. Nothing is terminated inside PostgreSQL." : undefined}
              >
                {event.executed ? "Applied in IDSF" : "Not applied"}
              </span>
            </div>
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
            <dt>Actor</dt><dd>{event.dbUser} ({event.dbRole}) {event.blocked ? <span className="badge crit" style={{ marginLeft: 6 }}>Blocked</span> : null}</dd>
            <dt>Database</dt><dd>{event.sourceDatabase}</dd>
            <dt>Asset</dt><dd className="mono">{event.assetName}</dd>
            <dt>Object type</dt><dd>{event.objectType ?? "—"}</dd>
            <dt>Session</dt><dd>{event.sessionId ?? "—"}</dd>
            <dt>Client address</dt><dd>{event.clientAddr ?? "—"}</dd>
            <dt>Source event</dt><dd className="mono">{event.sourceEventId ?? "—"}</dd>
          </dl>
          {isAdmin ? (
            <div className="row" style={{ marginTop: 14, gap: 8, flexWrap: "wrap" }}>
              {userBlocked ? (
                <button type="button" className="ghost small" disabled={busy} onClick={() => void unblockTarget("USER", event.dbUser)}>
                  Unblock user ({event.dbUser})
                </button>
              ) : (
                <button type="button" className="ghost small" disabled={busy} onClick={() => void blockTarget("USER", event.dbUser)}>
                  Block user ({event.dbUser})
                </button>
              )}
              {event.clientAddr ? (
                ipBlocked ? (
                  <button type="button" className="ghost small" disabled={busy} onClick={() => void unblockTarget("IP", event.clientAddr!)}>
                    Unblock IP ({event.clientAddr})
                  </button>
                ) : (
                  <button type="button" className="ghost small" disabled={busy} onClick={() => void blockTarget("IP", event.clientAddr!)}>
                    Block IP ({event.clientAddr})
                  </button>
                )
              ) : null}
              {event.queryMetadata ? (
                queryBlocked ? (
                  <button type="button" className="ghost small" disabled={busy} onClick={() => void unblockTarget("QUERY", event.queryMetadata)}>
                    Unblock query
                  </button>
                ) : (
                  <button type="button" className="ghost small" disabled={busy} onClick={() => void blockTarget("QUERY", event.queryMetadata)}>
                    Block query
                  </button>
                )
              ) : null}
              <Link to="/settings/alerts" className="btn ghost small" style={{ textDecoration: "none" }}>Manage policy &amp; blocklist</Link>
            </div>
          ) : null}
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
