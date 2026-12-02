import { api, type EventSummary } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EventTable } from "../components/EventTable";
import { Empty, ErrorNote, Loading, PageHeader, useLoad } from "../components/ui";

export function AlertsPage() {
  const { activeOrganizationId } = useAuth();
  const { data, error, loading } = useLoad(() => api<EventSummary[]>("/api/alerts"), [activeOrganizationId]);
  const rows = [...(data ?? [])].sort((a, b) => (b.riskScore ?? 0) - (a.riskScore ?? 0));
  return (
    <>
      <PageHeader title="Alerts" subtitle="Events that matched a supported detection rule, highest risk first." />
      <ErrorNote message={error} />
      {loading && !data ? <Loading /> : (
        <div className="card flush">
          {rows.length === 0 ? <Empty title="No active alerts">Events without a matching rule stay on the Events page.</Empty> : <EventTable rows={rows} />}
        </div>
      )}
    </>
  );
}
