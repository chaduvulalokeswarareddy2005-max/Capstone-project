import { Link } from "react-router-dom";
import { api, type AlertNotification, type AlertSettings, type EventSummary } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EventTable } from "../components/EventTable";
import { Empty, ErrorNote, Loading, PageHeader, threatPriority, useLoad } from "../components/ui";

export function AlertsPage() {
  const { activeOrganizationId } = useAuth();
  const { data, error, loading } = useLoad(async () => {
    const [alerts, settings, notifications] = await Promise.all([
      api<EventSummary[]>("/api/alerts"),
      activeOrganizationId
        ? api<AlertSettings>(`/api/organizations/${activeOrganizationId}/alert-settings`).catch(() => null)
        : Promise.resolve(null),
      activeOrganizationId
        ? api<AlertNotification[]>(`/api/organizations/${activeOrganizationId}/alert-notifications?limit=10`).catch(() => [])
        : Promise.resolve([]),
    ]);
    return { alerts, settings, notifications };
  }, [activeOrganizationId]);

  const rows = [...(data?.alerts ?? [])].sort((a, b) =>
    threatPriority(a.threatClass) - threatPriority(b.threatClass)
    || (b.riskScore ?? 0) - (a.riskScore ?? 0)
    || b.eventTime.localeCompare(a.eventTime));
  const settings = data?.settings;
  const recentNotifications = data?.notifications ?? [];

  return (
    <>
      <PageHeader title="Alerts" subtitle="Ranked by threat priority (SQLi, NoSQLi, Privilege abuse ahead of Abnormal query), risk score, and recency.">
        <Link to="/settings/alerts" className="btn ghost" style={{ textDecoration: "none" }}>Alerting &amp; blocks</Link>
      </PageHeader>
      <ErrorNote message={error} />
      {settings ? (
        <div className={`notice ${settings.configured ? "ok" : ""}`}>
          {settings.configured
            ? <>Automatic alerts enabled for <strong>{settings.alertEmail}</strong>{settings.smsEnabled && settings.mobileNumber ? ` · SMS (${settings.mobileNumber})` : ""}{settings.whatsappEnabled && settings.mobileNumber ? ` · WhatsApp (${settings.mobileNumber})` : ""}. High/Critical send immediately; Medium sends after {settings.mediumDelayMinutes} min. ({recentNotifications.length} recent dispatches logged)</>
            : <>Alert email is not configured yet. <Link to="/settings/alerts">Set mandatory alert email and optional SMS/WhatsApp</Link> to enable automatic dispatch.</>}
        </div>
      ) : null}
      {loading && !data ? <Loading /> : (
        <div className="card flush">
          {rows.length === 0 ? <Empty title="No active alerts">Events without a matching rule stay on the Events page.</Empty> : <EventTable rows={rows} />}
        </div>
      )}
    </>
  );
}
