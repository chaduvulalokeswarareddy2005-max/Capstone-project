import { useNavigate } from "react-router-dom";
import type { EventSummary } from "../api/client";
import { BandBadge, Empty, RiskMeter, ThreatBadge, formatTime, titleCase } from "./ui";

export function EventTable({ rows, compact = false }: { rows: EventSummary[]; compact?: boolean }) {
  const navigate = useNavigate();
  if (rows.length === 0) {
    return <Empty title="No events to show">Events appear here once a connector starts sending activity.</Empty>;
  }
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th><th>Actor</th>{compact ? null : <th>Database</th>}<th>Asset</th><th>Operation</th><th>Classification</th><th>Risk</th><th>Level</th>
            {compact ? null : <th>Response</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id} className="link-row" tabIndex={0} onClick={() => navigate(`/events/${row.id}`)}
              onKeyDown={(event) => { if (event.key === "Enter") navigate(`/events/${row.id}`); }}>
              <td>{formatTime(row.eventTime)}</td>
              <td>
                {row.dbUser}
                {row.blocked ? <span className="badge crit" style={{ marginLeft: 6 }}>Blocked</span> : null}
                <span className="sub">{row.dbRole}{row.clientAddr ? ` · ${row.clientAddr}` : ""}</span>
              </td>
              {compact ? null : <td>{row.sourceDatabase}</td>}
              <td className="mono">{row.assetName}</td>
              <td>{row.operationType ?? "—"}</td>
              <td><ThreatBadge threat={row.threatClass} /></td>
              <td><RiskMeter score={row.riskScore} band={row.riskBand} /></td>
              <td><BandBadge band={row.riskBand} /></td>
              {compact ? null : (
                <td>
                  {row.recommendedAction ? titleCase(row.recommendedAction) : "—"}
                  {row.executed ? (
                    <span
                      className="badge ok"
                      style={{ marginLeft: 6 }}
                      title="Recorded in the IDSF control plane. Nothing is terminated inside PostgreSQL."
                    >
                      Applied in IDSF
                    </span>
                  ) : null}
                  {row.blocked && row.rationale ? <span className="sub">{row.rationale}</span> : null}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
