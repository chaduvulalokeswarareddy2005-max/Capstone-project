import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type AlertNotification, type AlertSettings, type BlocklistResponse } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { BandBadge, ErrorNote, Loading, PageHeader, ThreatBadge, formatTime } from "../components/ui";

const TEST_ALERT_OPTIONS = [
  { value: "SQL_INJECTION", label: "1. SQL Injection (Critical · OR 1=1 · Block Query)" },
  { value: "NOSQL_INJECTION", label: "2. NoSQL Injection (Critical · $where · Alert Admin)" },
  { value: "PRIVILEGE_ABUSE", label: "3. Privilege Abuse (Critical · GRANT · Rollback)" },
  { value: "ABNORMAL_QUERY", label: "4. Abnormal Query (High · TRUNCATE · Alert Admin)" },
] as const;

export function AlertSettingsPage() {
  const { organizations, activeOrganizationId } = useAuth();
  const organization = organizations.find((item) => item.organizationId === activeOrganizationId);
  const isAdmin = organization?.role === "OWNER" || organization?.role === "ADMIN";

  const [settings, setSettings] = useState<AlertSettings | null>(null);
  const [notifications, setNotifications] = useState<AlertNotification[]>([]);
  const [blocklist, setBlocklist] = useState<BlocklistResponse>({ items: [], pgHbaRules: [], sqlRevokeStatements: [] });
  const [alertEmail, setAlertEmail] = useState("");
  const [mobileNumber, setMobileNumber] = useState("");
  const [smsEnabled, setSmsEnabled] = useState(false);
  const [whatsappEnabled, setWhatsappEnabled] = useState(false);
  const [mediumDelayMinutes, setMediumDelayMinutes] = useState("5");
  const [testTemplate, setTestTemplate] = useState<string>("SQL_INJECTION");

  const [targetType, setTargetType] = useState<"USER" | "IP">("USER");
  const [targetValue, setTargetValue] = useState("");
  const [blockReason, setBlockReason] = useState("");

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const refresh = useCallback(async () => {
    if (!activeOrganizationId) return;
    const [currentSettings, recentNotifications, currentBlocklist] = await Promise.all([
      api<AlertSettings>(`/api/organizations/${activeOrganizationId}/alert-settings`),
      api<AlertNotification[]>(`/api/organizations/${activeOrganizationId}/alert-notifications?limit=50`),
      api<BlocklistResponse>(`/api/organizations/${activeOrganizationId}/blocklist`),
    ]);
    setSettings(currentSettings);
    setAlertEmail(currentSettings.alertEmail || "");
    setMobileNumber(currentSettings.mobileNumber || "");
    setSmsEnabled(Boolean(currentSettings.smsEnabled));
    setWhatsappEnabled(Boolean(currentSettings.whatsappEnabled));
    setMediumDelayMinutes(String(currentSettings.mediumDelayMinutes ?? 5));
    setNotifications(recentNotifications);
    setBlocklist(currentBlocklist);
  }, [activeOrganizationId]);

  useEffect(() => {
    setLoading(true);
    setError("");
    setMessage("");
    if (!activeOrganizationId) {
      setLoading(false);
      return;
    }
    void refresh()
      .catch((reason: unknown) => setError(reason instanceof Error ? reason.message : "Could not load alerting settings."))
      .finally(() => setLoading(false));
  }, [activeOrganizationId, refresh]);

  async function saveAlertSettings(event: FormEvent) {
    event.preventDefault();
    if (!activeOrganizationId) return;
    if (!alertEmail.trim()) {
      setError("Email address is mandatory for automatic alerts.");
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(alertEmail.trim())) {
      setError("Enter a valid email address (for example name@gmail.com).");
      return;
    }
    if ((smsEnabled || whatsappEnabled) && !mobileNumber.trim()) {
      setError("Enter a mobile number to enable SMS or WhatsApp alerts.");
      return;
    }
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api<AlertSettings>(`/api/organizations/${activeOrganizationId}/alert-settings`, {
        method: "PUT",
        body: JSON.stringify({
          alertEmail: alertEmail.trim(),
          mobileNumber: mobileNumber.trim(),
          emailEnabled: true,
          smsEnabled,
          whatsappEnabled,
          mediumDelayMinutes: Number(mediumDelayMinutes) || 5,
        }),
      });
      await refresh();
      setMessage("Alert notification settings saved. High/Critical alerts send immediately; Medium alerts send after the configured delay.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save alert settings.");
    } finally {
      setBusy(false);
    }
  }

  async function triggerTestAlert() {
    if (!activeOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api(`/api/organizations/${activeOrganizationId}/alert-settings/test`, {
        method: "POST",
        body: JSON.stringify({ template: testTemplate }),
      });
      await refresh();
      setMessage(`Test alert (${testTemplate}) dispatched. Check the Automatic Alert Delivery Log below.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not send test alert.");
    } finally {
      setBusy(false);
    }
  }

  async function addBlock(event: FormEvent) {
    event.preventDefault();
    if (!activeOrganizationId || !targetValue.trim()) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const updated = await api<BlocklistResponse>(`/api/organizations/${activeOrganizationId}/blocklist`, {
        method: "POST",
        body: JSON.stringify({
          targetType,
          targetValue: targetValue.trim(),
          reason: blockReason.trim(),
        }),
      });
      setBlocklist(updated);
      setTargetValue("");
      setBlockReason("");
      setMessage(`${targetType === "USER" ? "User" : "IP address"} blocked and PostgreSQL enforcement rules updated.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not block target.");
    } finally {
      setBusy(false);
    }
  }

  async function removeBlock(blockId: string) {
    if (!activeOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const updated = await api<BlocklistResponse>(`/api/organizations/${activeOrganizationId}/blocklist/${blockId}`, {
        method: "DELETE",
      });
      setBlocklist(updated);
      setMessage("Block rule deactivated and recorded in audit trail.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not remove block rule.");
    } finally {
      setBusy(false);
    }
  }

  if (!activeOrganizationId) {
    return <PageHeader title="Alerting & blocks" subtitle="Select an organization first." />;
  }
  if (loading && !settings) return <Loading />;

  const providers = settings?.providers;
  const combinedRules = [...blocklist.pgHbaRules, ...blocklist.sqlRevokeStatements].join("\n");

  return (
    <>
      <PageHeader
        title="Alerting & blocks"
        subtitle={`Automatic risk-based alert notifications (Outlook/SMTP email mandatory, SMS/WhatsApp optional) and optional user/IP blocking for ${organization?.name ?? "organization"}.`}
      >
        <button type="button" className="ghost small" onClick={() => void refresh()} disabled={busy}>Refresh</button>
      </PageHeader>

      <ErrorNote message={error} />
      {message ? <div className="notice ok" role="status">{message}</div> : null}

      <div className="grid grid-2">
        <form className="card" noValidate onSubmit={(event) => void saveAlertSettings(event)}>
          <h3>Alert recipients &amp; timing</h3>
          <p className="muted" style={{ marginBottom: 12 }}>
            <strong>High / Critical</strong> threats send <strong>immediately</strong>. <strong>Medium</strong> threats send after the configured delay (default 5 minutes).
          </p>

          <label htmlFor="alert-email">Admin email address (mandatory *)</label>
          <input
            id="alert-email"
            type="email"
            required
            placeholder="secops@outlook.com"
            disabled={!isAdmin}
            value={alertEmail}
            onChange={(event) => setAlertEmail(event.target.value)}
          />

          <label htmlFor="alert-mobile" style={{ marginTop: 12 }}>Mobile number (optional, for SMS / WhatsApp)</label>
          <input
            id="alert-mobile"
            type="tel"
            placeholder="+919876543210"
            disabled={!isAdmin}
            value={mobileNumber}
            onChange={(event) => setMobileNumber(event.target.value)}
          />

          <div className="stack" style={{ gap: 8, marginTop: 14 }}>
            <label className="row" style={{ gap: 8, fontWeight: 500 }}>
              <input type="checkbox" checked readOnly disabled /> Email alerts (Nodemailer SMTP — mandatory)
              <span className={`badge ${providers?.emailLive ? "ok" : "neutral"}`}>
                {providers?.emailLive ? "Live Nodemailer" : "Simulated until SMTP set"}
              </span>
            </label>
            <label className="row" style={{ gap: 8, fontWeight: 500 }}>
              <input
                type="checkbox"
                checked={smsEnabled}
                disabled={!isAdmin}
                onChange={(event) => setSmsEnabled(event.target.checked)}
              />
              SMS alerts (optional)
              <span className={`badge ${providers?.smsLive ? "ok" : "neutral"}`}>
                {providers?.smsLive ? "Live Twilio" : "Simulated until Twilio set"}
              </span>
            </label>
            <label className="row" style={{ gap: 8, fontWeight: 500 }}>
              <input
                type="checkbox"
                checked={whatsappEnabled}
                disabled={!isAdmin}
                onChange={(event) => setWhatsappEnabled(event.target.checked)}
              />
              WhatsApp alerts (optional)
              <span className={`badge ${providers?.whatsappLive ? "ok" : "neutral"}`}>
                {providers?.whatsappLive ? "Live WhatsApp" : "Simulated until Twilio set"}
              </span>
            </label>
          </div>

          <label htmlFor="medium-delay" style={{ marginTop: 14 }}>Medium-risk delay (minutes)</label>
          <input
            id="medium-delay"
            type="number"
            min={1}
            max={60}
            step={1}
            disabled={!isAdmin}
            value={mediumDelayMinutes}
            onChange={(event) => setMediumDelayMinutes(event.target.value)}
          />

          {isAdmin ? (
            <div className="stack" style={{ marginTop: 16, gap: 10 }}>
              <div className="row" style={{ gap: 10 }}>
                <button type="submit" disabled={busy}>Save alert settings</button>
              </div>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                <select
                  aria-label="Test alert message option"
                  disabled={busy || !settings?.configured}
                  value={testTemplate}
                  onChange={(event) => setTestTemplate(event.target.value)}
                  style={{ flex: 1, minWidth: 220 }}
                >
                  {TEST_ALERT_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>{option.label}</option>
                  ))}
                </select>
                <button type="button" className="ghost" disabled={busy || !settings?.configured} onClick={() => void triggerTestAlert()}>
                  Send test alert
                </button>
              </div>
            </div>
          ) : (
            <p className="faint" style={{ marginTop: 12 }}>Only organization owners or admins can edit alert settings.</p>
          )}
        </form>

        <div className="card">
          <h3>Optional user &amp; IP blocklist</h3>
          <p className="muted" style={{ marginBottom: 12 }}>
            Optionally block a database user or client IP address. Matching events are flagged in the dashboard and PostgreSQL enforcement rules are generated below.
          </p>

          {isAdmin ? (
            <form onSubmit={(event) => void addBlock(event)} className="stack" style={{ gap: 10 }}>
              <div className="row" style={{ gap: 8 }}>
                <select
                  aria-label="Target type"
                  value={targetType}
                  onChange={(event) => setTargetType(event.target.value as "USER" | "IP")}
                  style={{ width: 140 }}
                >
                  <option value="USER">DB User</option>
                  <option value="IP">IP Address</option>
                </select>
                <input
                  type="text"
                  required
                  placeholder={targetType === "USER" ? "e.g. app_user or intruder" : "e.g. 10.0.0.5 or 192.168.1.0/24"}
                  value={targetValue}
                  onChange={(event) => setTargetValue(event.target.value)}
                />
              </div>
              <input
                type="text"
                placeholder="Reason (optional)"
                value={blockReason}
                onChange={(event) => setBlockReason(event.target.value)}
              />
              <div>
                <button type="submit" disabled={busy}>Add block rule</button>
              </div>
            </form>
          ) : null}

          <div className="table-wrap" style={{ marginTop: 14 }}>
            <table>
              <thead>
                <tr><th>Type</th><th>Target</th><th>Status</th><th>Action</th></tr>
              </thead>
              <tbody>
                {blocklist.items.length === 0 ? (
                  <tr><td colSpan={4} className="muted">No blocked users or IP addresses.</td></tr>
                ) : blocklist.items.map((item) => (
                  <tr key={item.id}>
                    <td>{item.targetType}</td>
                    <td className="mono">{item.targetValue}{item.reason ? <span className="sub">{item.reason}</span> : null}</td>
                    <td><span className={`badge ${item.active ? "crit" : "neutral"}`}>{item.active ? "Blocked" : "Unblocked"}</span></td>
                    <td>
                      {item.active && isAdmin ? (
                        <button type="button" className="ghost small" disabled={busy} onClick={() => void removeBlock(item.id)}>Unblock</button>
                      ) : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {combinedRules ? (
            <div style={{ marginTop: 14 }}>
              <strong style={{ fontSize: 13 }}>Generated PostgreSQL enforcement rules (DBA apply)</strong>
              <pre className="codeblock mono" style={{ marginTop: 8, fontSize: 12 }}>{combinedRules}</pre>
            </div>
          ) : null}
        </div>
      </div>

      <div className="card flush" style={{ marginTop: 16 }}>
        <h3 style={{ padding: "16px 20px 12px" }}>Automatic alert delivery log</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Channel</th>
                <th>Recipient</th>
                <th>Classification</th>
                <th>Level</th>
                <th>Timing</th>
                <th>Status</th>
                <th>Notes</th>
              </tr>
            </thead>
            <tbody>
              {notifications.length === 0 ? (
                <tr><td colSpan={8} className="muted" style={{ padding: 20 }}>No alert notifications scheduled or sent yet.</td></tr>
              ) : notifications.map((row) => (
                <tr key={row.id}>
                  <td>{formatTime(row.sentAt ?? row.scheduledFor)}</td>
                  <td><span className="badge info">{row.channel}</span></td>
                  <td className="mono">{row.recipient}</td>
                  <td><ThreatBadge threat={row.threatClass} /></td>
                  <td><BandBadge band={row.riskBand} /></td>
                  <td>{row.dispatchMode === "IMMEDIATE" ? "Immediate" : `Delayed (${settings?.mediumDelayMinutes ?? 5}m)`}</td>
                  <td>
                    <span className={`badge ${row.status === "SENT" ? "ok" : row.status === "FAILED" ? "crit" : row.status === "PENDING" ? "warn" : "neutral"}`}>
                      {row.status}
                    </span>
                  </td>
                  <td className="muted" style={{ maxWidth: 260, fontSize: 12 }}>{row.errorMessage || row.subject || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
