import { useMemo, useState } from "react";
import { api, type EventSummary } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EventTable } from "../components/EventTable";
import { ErrorNote, Loading, PageHeader, useLoad } from "../components/ui";

export function EventsPage() {
  const { activeOrganizationId } = useAuth();
  const { data, error, loading, reload } = useLoad(() => api<EventSummary[]>("/api/events"), [activeOrganizationId]);
  const [query, setQuery] = useState("");
  const [threat, setThreat] = useState("ALL");
  const [band, setBand] = useState("ALL");

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (data ?? []).filter((event) =>
      (threat === "ALL" || event.threatClass === threat) &&
      (band === "ALL" || event.riskBand === band) &&
      (!needle || [event.dbUser, event.sourceDatabase, event.assetName, event.operationType ?? ""].some((field) => field.toLowerCase().includes(needle))));
  }, [data, query, threat, band]);

  return (
    <>
      <PageHeader title="Events" subtitle="Normalized, masked PostgreSQL audit metadata with detection and risk results.">
        <button className="ghost" onClick={reload}>Refresh</button>
      </PageHeader>
      <ErrorNote message={error} />
      <div className="toolbar">
        <input aria-label="Search events" placeholder="Search user, database, asset or operation" value={query} onChange={(event) => setQuery(event.target.value)} />
        <select aria-label="Classification" value={threat} onChange={(event) => setThreat(event.target.value)}>
          <option value="ALL">All classifications</option><option value="SQL_INJECTION">SQL injection</option><option value="NOSQL_INJECTION">NoSQL injection</option><option value="PRIVILEGE_ABUSE">Privilege abuse</option><option value="ABNORMAL_QUERY">Abnormal query</option><option value="BENIGN">Benign</option><option value="UNKNOWN">Unknown</option>
        </select>
        <select aria-label="Risk level" value={band} onChange={(event) => setBand(event.target.value)}>
          <option value="ALL">All risk levels</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option>
        </select>
      </div>
      {loading && !data ? <Loading /> : <div className="card flush"><EventTable rows={rows} /></div>}
      {data ? <p className="faint" style={{ marginTop: 10 }}>{rows.length} of {data.length} events</p> : null}
    </>
  );
}
