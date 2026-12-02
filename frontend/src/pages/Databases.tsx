import { useState, type FormEvent } from "react";
import { api, type Connector, type MonitoredDatabase } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { Empty, ErrorNote, Loading, PageHeader, formatTime, timeAgo, useLoad } from "../components/ui";

function healthTone(status: string): string {
  if (status === "MONITORING" || status === "CONNECTED") return "ok";
  if (status === "DEGRADED") return "warn";
  return "danger";
}

export function DatabasesPage() {
  const { organizations, activeOrganizationId } = useAuth();
  const organization = organizations.find((item) => item.organizationId === activeOrganizationId);
  const isAdmin = organization?.role === "OWNER" || organization?.role === "ADMIN";
  const base = `/api/organizations/${activeOrganizationId}`;
  const { data, error, loading, reload } = useLoad(async () => {
    if (!activeOrganizationId) return { databases: [] as MonitoredDatabase[], connectors: [] as Connector[] };
    const [databases, connectors] = await Promise.all([api<MonitoredDatabase[]>(`${base}/databases`), api<Connector[]>(`${base}/connectors`)]);
    return { databases, connectors };
  }, [activeOrganizationId]);
  const [name, setName] = useState("");
  const [reference, setReference] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [notice, setNotice] = useState("");
  const [problem, setProblem] = useState("");
  const [token, setToken] = useState<{ database: string; value: string; expiresAt: string } | null>(null);

  async function register(event: FormEvent) {
    event.preventDefault();
    setProblem(""); setNotice("");
    try {
      await api(`${base}/databases`, { method: "POST", body: JSON.stringify({ name, authorizationConfirmed: confirmed, authorizationReference: reference }) });
      setName(""); setReference(""); setConfirmed(false);
      setNotice("Database registered. Generate an enrollment token to connect a connector.");
      reload();
    } catch (reason) {
      setProblem(reason instanceof Error ? reason.message : "Could not register the database.");
    }
  }
  async function enroll(database: MonitoredDatabase) {
    setProblem(""); setNotice("");
    try {
      const result = await api<{ token: string; expiresAt: string }>(`${base}/databases/${database.id}/enrollment`, { method: "POST" });
      setToken({ database: database.name, value: result.token, expiresAt: result.expiresAt });
    } catch (reason) {
      setProblem(reason instanceof Error ? reason.message : "Could not create an enrollment token.");
    }
  }
  async function revoke(connector: Connector) {
    if (!window.confirm("Revoke this connector? It will stop being able to send events.")) return;
    try {
      await api(`${base}/connectors/${connector.id}/revoke`, { method: "POST" });
      setNotice("Connector revoked.");
      reload();
    } catch (reason) {
      setProblem(reason instanceof Error ? reason.message : "Could not revoke the connector.");
    }
  }

  if (!activeOrganizationId) return <Empty title="Select an organization first" />;
  if (loading && !data) return <Loading />;
  const databases = data?.databases ?? [];
  const connectors = data?.connectors ?? [];

  return (
    <>
      <PageHeader title="Databases & connectors" subtitle="Registered PostgreSQL sources and the connectors that report their activity." />
      <ErrorNote message={error || problem} />
      {notice ? <div className="notice ok" role="status">{notice}</div> : null}
      {token ? (
        <div className="notice" role="status">
          <b>Enrollment token for {token.database}</b> — shown once, expires {formatTime(token.expiresAt)}.
          <code className="token">{token.value}</code>
          <button className="ghost small" style={{ marginTop: 10 }} onClick={() => setToken(null)}>Done</button>
        </div>
      ) : null}

      <div className="grid grid-main">
        <div className="card flush">
          {databases.length === 0 ? <Empty title="No databases yet">Register your first PostgreSQL database to begin monitoring.</Empty> : (
            <div className="table-wrap"><table>
              <thead><tr><th>Database</th><th>State</th><th>Connector</th><th>Last event</th><th /></tr></thead>
              <tbody>{databases.map((database) => {
                const connector = connectors.find((item) => item.databaseId === database.id && item.status !== "REVOKED") ?? connectors.find((item) => item.databaseId === database.id);
                return (
                  <tr key={database.id}>
                    <td><b>{database.name}</b><span className="sub">{database.databaseType} · added {formatTime(database.createdAt)}</span></td>
                    <td><span className="badge neutral">{database.state.replace(/_/g, " ")}</span></td>
                    <td>{connector ? <><span className={`badge ${healthTone(connector.healthStatus)}`}>{connector.healthStatus}</span>
                      <span className="sub">heartbeat {connector.lastHeartbeatAt ? timeAgo(connector.lastHeartbeatAt) : "never"}{connector.parsingErrorCount ? ` · ${connector.parsingErrorCount} parse errors` : ""}</span></> : <span className="faint">Not connected</span>}</td>
                    <td className="muted">{connector?.lastEventAt ? timeAgo(connector.lastEventAt) : "—"}</td>
                    <td className="right">{isAdmin ? <div className="row" style={{ justifyContent: "flex-end" }}>
                      <button className="small" onClick={() => void enroll(database)}>Enrollment token</button>
                      {connector && connector.status !== "REVOKED" ? <button className="small ghost" onClick={() => void revoke(connector)}>Revoke</button> : null}
                    </div> : null}</td>
                  </tr>);
              })}</tbody>
            </table></div>
          )}
        </div>

        {isAdmin ? (
          <form className="card" onSubmit={(event) => void register(event)}>
            <h3>Register database</h3>
            <label htmlFor="db-name">Name</label>
            <input id="db-name" value={name} onChange={(event) => setName(event.target.value)} placeholder="production-ledger" maxLength={160} required />
            <label htmlFor="db-ref">Authorization reference</label>
            <input id="db-ref" value={reference} onChange={(event) => setReference(event.target.value)} placeholder="Ticket or approval ID" maxLength={500} required />
            <label className="check" htmlFor="db-confirm">
              <input id="db-confirm" type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
              I am authorized to monitor this database
            </label>
            <button type="submit" className="wide" disabled={!confirmed || !name || !reference}>Register database</button>
          </form>
        ) : null}
      </div>
    </>
  );
}
