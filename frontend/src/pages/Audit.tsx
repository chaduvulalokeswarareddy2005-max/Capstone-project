import { useMemo, useState } from "react";
import { api, type AuditEntry } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { Empty, ErrorNote, Loading, PageHeader, formatTime, titleCase, useLoad } from "../components/ui";

export function AuditPage() {
  const { activeOrganizationId } = useAuth();
  const { data, error, loading } = useLoad(() => api<AuditEntry[]>("/api/audit"), [activeOrganizationId]);
  const [query, setQuery] = useState("");
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (data ?? []).filter((entry) => !needle || [entry.actorUsername, entry.action, entry.resourceType, entry.resourceId, entry.details ?? ""].some((field) => field.toLowerCase().includes(needle)));
  }, [data, query]);
  return (
    <>
      <PageHeader title="Audit log" subtitle="Who did what, and when." />
      <ErrorNote message={error} />
      <div className="toolbar"><input aria-label="Search audit log" placeholder="Search actor, action or resource" value={query} onChange={(event) => setQuery(event.target.value)} /></div>
      {loading && !data ? <Loading /> : (
        <div className="card flush">
          {rows.length === 0 ? <Empty title="No audit entries" /> : (
            <div className="table-wrap"><table>
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Details</th></tr></thead>
              <tbody>{rows.map((entry) => (
                <tr key={entry.id}>
                  <td>{formatTime(entry.createdAt)}</td><td>{entry.actorUsername}</td>
                  <td><span className="badge info">{titleCase(entry.action)}</span></td>
                  <td>{titleCase(entry.resourceType)}<span className="sub mono">{entry.resourceId}</span></td>
                  <td className="muted">{entry.details || "—"}</td>
                </tr>))}</tbody>
            </table></div>
          )}
        </div>
      )}
    </>
  );
}
