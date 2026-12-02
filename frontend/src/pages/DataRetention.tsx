import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type RetentionPolicy, type RetentionPreview } from "../api/client";
import { useAuth } from "../auth/AuthContext";

const EMPTY_COUNTS: RetentionPreview["records"] = {
  monitoredEvents: 0,
  detectionResults: 0,
  riskAssessments: 0,
  responseDecisions: 0,
  connectorEvents: 0,
  tenantAuditRecords: 0,
  auditRecords: 0,
};

export function DataRetentionPage() {
  const { organizations, activeOrganizationId } = useAuth();
  const organization = organizations.find((item) => item.organizationId === activeOrganizationId);
  const isAdmin = organization?.role === "OWNER" || organization?.role === "ADMIN";
  const [policy, setPolicy] = useState<RetentionPolicy | null>(null);
  const [preview, setPreview] = useState<RetentionPreview | null>(null);
  const [days, setDays] = useState("365");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    if (!activeOrganizationId || !isAdmin) return;
    const [current, estimate] = await Promise.all([
      api<RetentionPolicy>(`/api/organizations/${activeOrganizationId}/settings/data-retention`),
      api<RetentionPreview>(`/api/organizations/${activeOrganizationId}/settings/data-retention/preview`),
    ]);
    setPolicy(current);
    setDays(String(current.retentionDays));
    setPreview(estimate);
  }, [activeOrganizationId, isAdmin]);

  useEffect(() => {
    setError("");
    setMessage("");
    setPolicy(null);
    setPreview(null);
    if (!activeOrganizationId || !isAdmin) return;
    void refresh().catch(() => setError("Could not load retention policy or preview."));
  }, [activeOrganizationId, isAdmin, refresh]);

  async function savePolicy(event: FormEvent) {
    event.preventDefault();
    const retentionDays = Number(days);
    if (!Number.isInteger(retentionDays) || retentionDays < 30 || retentionDays > 365) {
      setError("Retention must be a whole number from 30 to 365 days.");
      return;
    }
    if (!activeOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api<RetentionPolicy>(`/api/organizations/${activeOrganizationId}/settings/data-retention`, {
        method: "PATCH",
        body: JSON.stringify({ retentionDays }),
      });
      await refresh();
      setMessage("Organization retention policy saved and recorded in the audit trail.");
    } catch {
      setError("Could not save retention policy. The value must be between 30 and 365 days.");
    } finally {
      setBusy(false);
    }
  }

  async function setLegalHold(legalHold: boolean) {
    if (!activeOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api<RetentionPolicy>(
        `/api/organizations/${activeOrganizationId}/settings/data-retention/legal-hold`,
        { method: "PUT", body: JSON.stringify({ legalHold }) },
      );
      await refresh();
      setMessage(legalHold ? "Legal hold enabled. Cleanup is paused." : "Legal hold removed.");
    } catch {
      setError("Could not update the organization's legal hold.");
    } finally {
      setBusy(false);
    }
  }

  if (!activeOrganizationId) return <section><h2>Data retention</h2><p>Select an organization first.</p></section>;
  if (!isAdmin) {
    return <section><h2>Data retention</h2><p className="error">Organization owner or admin access is required.</p></section>;
  }

  const counts = preview?.records ?? EMPTY_COUNTS;
  return (
    <section>
      <h2>Organization settings · Data retention</h2>
      <p>Retention is configured independently for <strong>{organization?.name}</strong>.</p>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {message ? <p role="status">{message}</p> : null}

      <div className="grid-2">
        <form className="card" onSubmit={(event) => void savePolicy(event)}>
          <h3>Retention period</h3>
          <p>Keep monitoring and audit records for 30–365 days. New organizations default to 365 days.</p>
          <label htmlFor="retention-days">Days to retain</label>
          <input
            id="retention-days"
            type="number"
            min={30}
            max={365}
            step={1}
            required
            value={days}
            onChange={(event) => {
              const value = event.target.value;
              setDays(value);
              const parsed = Number(value);
              setError(value && Number.isInteger(parsed) && parsed >= 30 && parsed <= 365
                ? ""
                : "Retention must be a whole number from 30 to 365 days.");
            }}
          />
          <button type="submit" disabled={busy}>Save retention</button>
        </form>

        <div className="card">
          <h3>Legal hold</h3>
          <p>A legal hold pauses scheduled deletion for this organization until an owner/admin removes it.</p>
          <p>Status: <strong>{policy?.legalHold ? "Active" : "Not active"}</strong></p>
          {policy?.legalHold
            ? <button className="ghost" type="button" disabled={busy} onClick={() => void setLegalHold(false)}>Remove legal hold</button>
            : <button type="button" disabled={busy} onClick={() => void setLegalHold(true)}>Enable legal hold</button>}
        </div>
      </div>

      <div className="card" style={{ marginTop: "1rem" }}>
        <h3>Deletion preview (dry run)</h3>
        <p>
          Estimated expired records: <strong>{preview?.totalRecords ?? 0}</strong>
          {preview?.cutoff ? ` · Before ${new Date(preview.cutoff).toLocaleString()}` : ""}
        </p>
        <p>
          Enforcement: <strong>{policy?.enforcementEnabled ? "Enabled" : "Disabled"}</strong>.
          This preview never deletes records. Actual cleanup is disabled unless an operator explicitly enables
          <code> IDSF_RETENTION_ENFORCEMENT_ENABLED</code>; legal hold always pauses deletion.
        </p>
        <table>
          <thead><tr><th>Record type</th><th>Expired count</th></tr></thead>
          <tbody>
            {Object.entries(counts).map(([name, count]) => (
              <tr key={name}><td>{name}</td><td>{count}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
