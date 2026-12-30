import type { AlertNotification, AlertSettings, AuditEntry, BlockRule, Connector, EventDetail, EventSummary, MonitoredDatabase, ResponsePolicy, RetentionPolicy, RetentionPreview } from "../api/client";

/* Demo-mode data. Enabled only with VITE_DEMO_MODE=true; never used against a real backend. */

const ORG = "11111111-1111-4111-8111-111111111111";
const DB1 = "22222222-2222-4222-8222-222222222221";
const DB2 = "22222222-2222-4222-8222-222222222222";
const HOUR = 3_600_000;

let seed = 7;
function rand(): number {
  seed = (seed * 16807) % 2147483647;
  return (seed - 1) / 2147483646;
}
function pick<T>(items: T[]): T {
  return items[Math.floor(rand() * items.length)];
}

const ROLE_FACTOR: Record<string, number> = { dba_admin: 1, app_user: 0.5, etl_service: 0.6, reporting_ro: 0.3, analyst_jane: 0.4 };

type Template = {
  cls: string; op: string; objectType: string; weight: number; query: string; ruleId: string; confidence: number; anomaly?: number;
  impact: number; explanation: string; action: string; asset: string; sensitivity: number; roles?: string[];
};

const TEMPLATES: Template[] = [
  { cls: "BENIGN", op: "SELECT", objectType: "TABLE", weight: 22, query: "SELECT id, name FROM public.users WHERE id = ?", ruleId: "NO_THREAT_INDICATORS", confidence: 0, impact: 0.1, explanation: "No injection, privilege or abnormal-query indicator matched this query; it is treated as normal activity.", action: "MONITOR", asset: "public.users", sensitivity: 0.8 },
  { cls: "BENIGN", op: "SELECT", objectType: "TABLE", weight: 14, query: "SELECT total FROM public.orders WHERE customer_id = ? AND status = ?", ruleId: "NO_THREAT_INDICATORS", confidence: 0, impact: 0.1, explanation: "No injection, privilege or abnormal-query indicator matched this query; it is treated as normal activity.", action: "MONITOR", asset: "public.orders", sensitivity: 0.5 },
  { cls: "BENIGN", op: "INSERT", objectType: "TABLE", weight: 8, query: "INSERT INTO public.orders (customer_id, total) VALUES (?, ?)", ruleId: "NO_THREAT_INDICATORS", confidence: 0, impact: 0.6, explanation: "No injection, privilege or abnormal-query indicator matched this query; it is treated as normal activity.", action: "MONITOR", asset: "public.orders", sensitivity: 0.5 },
  { cls: "BENIGN", op: "UPDATE", objectType: "TABLE", weight: 6, query: "UPDATE public.products SET stock = ? WHERE id = ?", ruleId: "NO_THREAT_INDICATORS", confidence: 0, impact: 0.6, explanation: "No injection, privilege or abnormal-query indicator matched this query; it is treated as normal activity.", action: "MONITOR", asset: "public.products", sensitivity: 0.2 },
  { cls: "SQL_INJECTION", op: "SELECT", objectType: "TABLE", weight: 4, query: "SELECT * FROM public.users WHERE name = ? OR ? = ?", ruleId: "SQLI_TAUTOLOGY", confidence: 0.92, impact: 1.0, explanation: "An always-true condition (for example OR 1=1) alters the query logic. Matched indicators: TAUTOLOGY. This is rule evidence, not proof of malicious intent.", action: "BLOCK_QUERY", asset: "public.users", sensitivity: 0.8 },
  { cls: "SQL_INJECTION", op: "SELECT", objectType: "TABLE", weight: 2, query: "SELECT id FROM public.users WHERE id = ? UNION SELECT password FROM admin", ruleId: "SQLI_UNION_SELECT", confidence: 0.85, impact: 1.0, explanation: "A UNION SELECT is appended to the query. Matched indicators: UNION_SELECT.", action: "BLOCK_QUERY", asset: "public.users", sensitivity: 0.8 },
  { cls: "SQL_INJECTION", op: "SELECT", objectType: "TABLE", weight: 2, query: "SELECT 1; DROP TABLE public.accounts", ruleId: "SQLI_STACKED_DESTRUCTIVE", confidence: 0.95, impact: 1, explanation: "A destructive or modifying statement is chained after another statement. Matched indicators: STACKED_DESTRUCTIVE, DESTRUCTIVE_OPERATION.", action: "BLOCK_QUERY", asset: "public.accounts", sensitivity: 0.9 },
  { cls: "SQL_INJECTION", op: "SELECT", objectType: "TABLE", weight: 1, query: "SELECT * FROM public.orders WHERE id = ? AND pg_sleep(?) IS NULL", ruleId: "SQLI_TIME_BASED", confidence: 0.88, impact: 1.0, explanation: "A delay function (pg_sleep) is characteristic of blind SQL injection. Matched indicators: TIME_BASED.", action: "BLOCK_QUERY", asset: "public.orders", sensitivity: 0.5 },
  { cls: "NOSQL_INJECTION", op: "SELECT", objectType: "TABLE", weight: 3, query: "SELECT * FROM public.documents WHERE data @> ?", ruleId: "NOSQL_OPERATOR_INJECTION", confidence: 0.9, impact: 0.95, explanation: "A NoSQL query operator such as $ne, $gt, $regex or $where appears in the input. Matched indicators: NOSQL_OPERATOR.", action: "ALERT_ADMINISTRATOR", asset: "public.documents", sensitivity: 0.6 },
  { cls: "NOSQL_INJECTION", op: "SELECT", objectType: "TABLE", weight: 1, query: "SELECT * FROM public.sessions WHERE doc @> ?", ruleId: "NOSQL_JAVASCRIPT_INJECTION", confidence: 0.92, impact: 0.95, explanation: "Server-side JavaScript or a collection command is embedded in the query. Matched indicators: NOSQL_JAVASCRIPT, NOSQL_OPERATOR.", action: "BLOCK_QUERY", asset: "public.sessions", sensitivity: 0.7 },
  { cls: "ABNORMAL_QUERY", op: "DELETE", objectType: "TABLE", weight: 4, query: "DELETE FROM public.orders", ruleId: "ABNORMAL_MASS_MODIFICATION", confidence: 0.7, anomaly: 0.7, impact: 0.55, explanation: "An UPDATE or DELETE without a WHERE clause affects every row. Matched indicators: MASS_MODIFICATION.", action: "ALERT_ADMINISTRATOR", asset: "public.orders", sensitivity: 0.5 },
  { cls: "ABNORMAL_QUERY", op: "SELECT", objectType: "TABLE", weight: 3, query: "SELECT table_name FROM information_schema.tables", ruleId: "ABNORMAL_SYSTEM_CATALOG", confidence: 0.6, anomaly: 0.6, impact: 0.35, explanation: "The query inspects system catalogs, which is typical of reconnaissance. Matched indicators: SYSTEM_CATALOG_ACCESS.", action: "ALERT_ADMINISTRATOR", asset: "information_schema.tables", sensitivity: 0.5 },
  { cls: "ABNORMAL_QUERY", op: "INSERT", objectType: "TABLE", weight: 2, query: "INSERT INTO public.audit_notes (body) VALUES (?)", ruleId: "ABNORMAL_ROLE_MISMATCH", confidence: 0.75, anomaly: 0.75, impact: 0.55, explanation: "A read-only role attempted a write or schema-changing operation. Matched indicators: ROLE_MISMATCH.", action: "ALERT_ADMINISTRATOR", asset: "public.audit_notes", sensitivity: 0.4, roles: ["reporting_ro"] },
  { cls: "ABNORMAL_QUERY", op: "DROP", objectType: "TABLE", weight: 1, query: "DROP TABLE public.staging_import", ruleId: "ABNORMAL_DESTRUCTIVE_OPERATION", confidence: 0.75, anomaly: 0.75, impact: 0.6, explanation: "A destructive DROP or TRUNCATE operation. Matched indicators: DESTRUCTIVE_OPERATION.", action: "RESTRICT_SESSION", asset: "public.staging_import", sensitivity: 0.2 },
  { cls: "ABNORMAL_QUERY", op: "SELECT", objectType: "TABLE", weight: 2, query: "SELECT * FROM public.customers", ruleId: "ABNORMAL_BULK_READ", confidence: 0.5, anomaly: 0.5, impact: 0.35, explanation: "An unfiltered SELECT * could export an entire table. Matched indicators: BULK_READ.", action: "ALERT_ADMINISTRATOR", asset: "public.customers", sensitivity: 0.6 },
  { cls: "PRIVILEGE_ABUSE", op: "GRANT", objectType: "TABLE", weight: 3, query: "GRANT SELECT ON TABLE public.accounts TO report_reader", ruleId: "PRIVILEGE_ROLE_CHANGE", confidence: 0.9, impact: 0.95, explanation: "A GRANT or REVOKE changes privileges. Matched indicators: PRIVILEGE_CHANGE.", action: "RESTRICT_SESSION", asset: "public.accounts", sensitivity: 0.9 },
  { cls: "PRIVILEGE_ABUSE", op: "REVOKE", objectType: "TABLE", weight: 1, query: "REVOKE ALL ON public.payments FROM bob", ruleId: "PRIVILEGE_ROLE_CHANGE", confidence: 0.9, impact: 0.95, explanation: "A GRANT or REVOKE changes privileges. Matched indicators: PRIVILEGE_CHANGE.", action: "RESTRICT_SESSION", asset: "public.payments", sensitivity: 1 },
  { cls: "PRIVILEGE_ABUSE", op: "ALTER", objectType: "ROLE", weight: 1, query: "ALTER ROLE bob SUPERUSER", ruleId: "PRIVILEGE_ROLE_ESCALATION", confidence: 0.92, impact: 0.95, explanation: "A role or session was elevated (SUPERUSER/CREATEROLE, SET ROLE, ALTER SYSTEM or default privileges). Matched indicators: ROLE_ESCALATION.", action: "ROLL_BACK_TRANSACTION", asset: "pg_roles", sensitivity: 0.95 },
];

function buildEvents(): { summaries: EventSummary[]; details: Map<string, EventDetail> } {
  const summaries: EventSummary[] = [];
  const details = new Map<string, EventDetail>();
  const users = Object.keys(ROLE_FACTOR);
  const total = TEMPLATES.reduce((sum, item) => sum + item.weight, 0);
  const now = Date.now();
  for (let i = 0; i < 80; i += 1) {
    let ticket = rand() * total;
    let template = TEMPLATES[0];
    for (const candidate of TEMPLATES) {
      ticket -= candidate.weight;
      if (ticket <= 0) { template = candidate; break; }
    }
    // make sure every class appears near the top of the list
    if (i < TEMPLATES.length && [4, 8, 10, 15, 16].includes(i)) template = TEMPLATES[i];
    const user = template.roles ? template.roles[0] : pick(users);
    const role = ROLE_FACTOR[user];
    const database = rand() < 0.65 ? "production-ledger" : "customer-crm";
    const ruleScore = template.anomaly ? 0 : template.confidence;
    const anomalyScore = template.anomaly ?? 0;
    const combined = 0.6 * ruleScore + 0.4 * anomalyScore;
    const risk = Math.min(1, 0.2 * role + 0.3 * Math.max(ruleScore, anomalyScore) + 0.2 * template.sensitivity + 0.3 * template.impact);
    const band: EventSummary["riskBand"] = risk >= 0.75 ? "CRITICAL" : risk >= 0.5 ? "HIGH" : risk >= 0.25 ? "MEDIUM" : "LOW";
    const threat = template.cls;
    const id = `e${String(i + 1).padStart(4, "0")}-demo-0000-4000-8000-${String(100000 + i)}`;
    const eventTime = new Date(now - i * 0.3 * HOUR - Math.floor(rand() * 900_000)).toISOString();
    const sufficiency: EventSummary["evidenceSufficiency"] = threat === "BENIGN" ? "NO_INDICATORS_MATCHED" : "SUPPORTED_RULE_MATCH";
    const summary: EventSummary = {
      id, eventTime, dbUser: user, dbRole: user, sourceDatabase: database, assetName: template.asset, operationType: template.op,
      threatClass: threat, evidenceSufficiency: sufficiency, riskScore: Number(risk.toFixed(2)), riskBand: band,
      riskBandQualification: threat === "BENIGN" ? "QUALIFIED_NO_INDICATORS" : "QUALIFIED_RULE_MATCH",
      detectionRuleId: template.ruleId, detectionExplanation: template.explanation, modelVersion: "rules-v1",
      recommendedAction: template.action, executed: threat !== "BENIGN" && template.action !== "MONITOR" && template.action !== "ALERT_ADMINISTRATOR",
      rationale: threat === "BENIGN" ? "No threat indicators matched. Continue routine monitoring." : `Response: ${template.action} applied in IDSF.`,
    };
    summaries.push(summary);
    details.set(id, {
      ...summary,
      sourceEventId: `pg-${1000 + i}`, databaseId: database === "production-ledger" ? DB1 : DB2, connectorId: "33333333-3333-4333-8333-333333333331",
      objectType: template.objectType, sessionId: `sess-${(i % 7) + 1}`, clientAddr: `10.0.${(i % 4) + 1}.${20 + (i % 30)}`,
      assetSensitivity: template.sensitivity, queryMetadata: template.query, fixtureLabel: null,
      ruleScore, anomalyScore, combinedScore: Number(combined.toFixed(2)),
      roleFactor: role, ruleConfidenceFactor: Math.max(ruleScore, anomalyScore), assetSensitivityFactor: template.sensitivity, impactFactor: template.impact,
      enforcementEnabled: summary.executed,
      rationale: summary.rationale ?? "No threat indicators matched.",
    });
  }
  return { summaries, details };
}

const { summaries: EVENTS, details: DETAILS } = buildEvents();

const AUDIT: AuditEntry[] = [
  ["LOGIN_SUCCESS", "USER", "owner"], ["DATABASE_REGISTERED", "DATABASE", "production-ledger"], ["CONNECTOR_ENROLLED", "CONNECTOR", "connector-1"],
  ["EVENTS_INGESTED", "CONNECTOR", "connector-1"], ["DATABASE_REGISTERED", "DATABASE", "customer-crm"], ["CONNECTOR_ENROLLED", "CONNECTOR", "connector-2"],
  ["RETENTION_POLICY_UPDATED", "ORGANIZATION", "Acme Corp"], ["INVITATION_CREATED", "USER", "analyst_jane"], ["MFA_ENABLED", "USER", "owner"], ["LOGIN_SUCCESS", "USER", "analyst_jane"],
].map(([action, resourceType, resourceId], index) => ({
  id: `a${index}`, createdAt: new Date(Date.now() - index * 2.2 * HOUR).toISOString(), actorUsername: index % 3 === 2 ? "analyst_jane" : "owner",
  action, resourceType, resourceId, details: index === 6 ? "retentionDays=365" : "",
}));

let databases: MonitoredDatabase[] = [
  { id: DB1, name: "production-ledger", databaseType: "POSTGRESQL", state: "MONITORING", retentionDays: 365, createdAt: new Date(Date.now() - 12 * 24 * HOUR).toISOString() },
  { id: DB2, name: "customer-crm", databaseType: "POSTGRESQL", state: "MONITORING", retentionDays: 365, createdAt: new Date(Date.now() - 5 * 24 * HOUR).toISOString() },
];
const CONNECTORS: Connector[] = [
  { id: "33333333-3333-4333-8333-333333333331", databaseId: DB1, version: "1.0.0", status: "ACTIVE", enrolledAt: new Date(Date.now() - 12 * 24 * HOUR).toISOString(), lastHeartbeatAt: new Date(Date.now() - 20_000).toISOString(), monitoringStatus: "MONITORING", lastEventAt: new Date(Date.now() - 4 * 60_000).toISOString(), parsingErrorCount: 0, logGapCount: 0, duplicateEventCount: 3, healthStatus: "MONITORING" },
  { id: "33333333-3333-4333-8333-333333333332", databaseId: DB2, version: "1.0.0", status: "ACTIVE", enrolledAt: new Date(Date.now() - 5 * 24 * HOUR).toISOString(), lastHeartbeatAt: new Date(Date.now() - 9 * 60_000).toISOString(), monitoringStatus: "MONITORING", lastEventAt: new Date(Date.now() - 31 * 60_000).toISOString(), parsingErrorCount: 2, logGapCount: 1, duplicateEventCount: 0, healthStatus: "DEGRADED" },
];
let retention: RetentionPolicy = { organizationId: ORG, retentionDays: 365, legalHold: false, enforcementEnabled: false };
let alertSettings: AlertSettings = {
  organizationId: ORG, configured: true, alertEmail: "secops@outlook.com", mobileNumber: "+919876543210",
  emailEnabled: true, smsEnabled: false, whatsappEnabled: false, mediumDelayMinutes: 5,
  updatedBy: "demo.owner", updatedAt: new Date().toISOString(),
  providers: { emailLive: false, smsLive: false, whatsappLive: false },
};
let demoNotifications: AlertNotification[] = [
  {
    id: "n1", eventId: EVENTS[0]?.id ?? null, threatClass: "SQL_INJECTION", riskBand: "CRITICAL", riskScore: 0.78,
    channel: "EMAIL", recipient: "secops@outlook.com", dispatchMode: "IMMEDIATE", status: "SIMULATED",
    scheduledFor: new Date().toISOString(), sentAt: new Date().toISOString(),
    subject: "[IDSF CRITICAL] SQL_INJECTION on production-ledger/public.users", summary: "Immediate alert",
    errorMessage: "Demo mode simulated delivery", createdAt: new Date().toISOString(),
  },
];
let demoBlocks: BlockRule[] = [];
let demoResponsePolicy: ResponsePolicy = {
  organizationId: ORG,
  autoResponseEnabled: true,
  autoBlockSqlInjection: true,
  autoBlockNosqlInjection: true,
  autoRollbackPrivilegeAbuse: true,
  autoBlockAbnormalHigh: true,
  queryRepeatThreshold: 2,
  userRepeatThreshold: 3,
  ipRepeatThreshold: 3,
  windowMinutes: 15,
  updatedBy: "demo.owner",
  updatedAt: new Date().toISOString(),
  recentActions: [],
};

function blocklistPayload() {
  return {
    items: demoBlocks,
    pgHbaRules: demoBlocks.filter((b) => b.active && b.targetType === "IP").map((b) => `host    all    all    ${b.targetValue}/32 reject    # IDSF blocked IP`),
    sqlRevokeStatements: demoBlocks.filter((b) => b.active && b.targetType === "USER").map((b) => `ALTER ROLE "${b.targetValue}" NOLOGIN;`),
    queryBlockRules: demoBlocks.filter((b) => b.active && b.targetType === "QUERY").map((b) => `BLOCK_QUERY: ${b.targetValue}`),
  };
}

function preview(): RetentionPreview {
  return {
    organizationId: ORG, retentionDays: retention.retentionDays, legalHold: retention.legalHold,
    cutoff: new Date(Date.now() - retention.retentionDays * 24 * HOUR).toISOString(), dryRun: true, enforcementEnabled: false, totalRecords: 0,
    records: { monitoredEvents: 0, detectionResults: 0, riskAssessments: 0, responseDecisions: 0, connectorEvents: 0, tenantAuditRecords: 0, auditRecords: 0 },
  };
}

let signedIn = false;
const wait = (ms = 220) => new Promise((resolve) => setTimeout(resolve, ms));

export async function mockApi<T>(path: string, init: RequestInit = {}): Promise<T> {
  await wait();
  const method = (init.method ?? "GET").toUpperCase();
  const body = init.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
  const out = (value: unknown) => value as T;

  if (path === "/api/auth/session") {
    if (!signedIn && sessionStorage.getItem("idsf_demo_signed_in") !== "1") throw new Error("Unauthorized");
    signedIn = true;
    return out({ username: "demo.owner", role: "ANALYST", mfaSetupRequired: false });
  }
  if (path === "/api/auth/login" || path === "/api/organizations/register") {
    signedIn = true;
    sessionStorage.setItem("idsf_demo_signed_in", "1");
    return out({ username: String(body.username || "demo.owner"), role: "ANALYST", organizationId: ORG, mfaSetupRequired: false });
  }
  if (path === "/api/auth/logout") {
    signedIn = false;
    sessionStorage.removeItem("idsf_demo_signed_in");
    return out({ status: "ok" });
  }
  if (path === "/api/organizations") return out([{ organizationId: ORG, name: "Acme Corp (demo)", role: "OWNER" }]);
  if (path === "/api/events") return out(EVENTS);
  if (path === "/api/alerts") return out(EVENTS.filter((event) => event.evidenceSufficiency === "SUPPORTED_RULE_MATCH"));
  if (path.startsWith("/api/events/")) {
    const detail = DETAILS.get(path.split("/").pop() ?? "");
    if (!detail) throw new Error("Event not found");
    return out(detail);
  }
  if (path === "/api/audit") return out(AUDIT);
  if (/\/databases$/.test(path)) {
    if (method === "POST") {
      const created: MonitoredDatabase = { id: crypto.randomUUID(), name: String(body.name), databaseType: "POSTGRESQL", state: "PENDING_SETUP", retentionDays: retention.retentionDays, createdAt: new Date().toISOString() };
      databases = [created, ...databases];
      return out({ id: created.id, organizationId: ORG, name: created.name, databaseType: "POSTGRESQL", state: "PENDING_SETUP" });
    }
    return out(databases);
  }
  if (/\/connectors$/.test(path)) return out(CONNECTORS);
  if (/\/enrollment$/.test(path)) return out({ token: `demo-${crypto.randomUUID().replace(/-/g, "")}`, expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(), oneTime: true });
  if (/\/revoke$/.test(path)) {
    const id = path.split("/").slice(-2, -1)[0];
    const target = CONNECTORS.find((connector) => connector.id === id);
    if (target) { target.status = "REVOKED"; target.healthStatus = "REVOKED"; }
    return out({ connectorId: id, status: "REVOKED" });
  }
  if (path.endsWith("/data-retention/preview")) return out(preview());
  if (path.endsWith("/data-retention/legal-hold")) { retention = { ...retention, legalHold: Boolean(body.legalHold) }; return out(retention); }
  if (path.endsWith("/data-retention")) {
    if (method === "PATCH") retention = { ...retention, retentionDays: Number(body.retentionDays) };
    return out(retention);
  }
  if (path.endsWith("/alert-settings/test")) {
    const template = String(body.template || "SQL_INJECTION");
    const riskBand = template === "ABNORMAL_QUERY" ? "HIGH" : "CRITICAL";
    const testRow: AlertNotification = {
      id: crypto.randomUUID(), eventId: null, threatClass: template, riskBand, riskScore: template === "ABNORMAL_QUERY" ? 0.71 : 0.78,
      channel: "EMAIL", recipient: alertSettings.alertEmail, dispatchMode: "IMMEDIATE", status: "SIMULATED",
      scheduledFor: new Date().toISOString(), sentAt: new Date().toISOString(),
      subject: `[IDSF TEST][${riskBand}] ${template} alert`, summary: `Demo test alert for ${template}`,
      errorMessage: "Demo mode simulated delivery", createdAt: new Date().toISOString(),
    };
    demoNotifications = [testRow, ...demoNotifications];
    return out([testRow]);
  }
  if (path.endsWith("/alert-settings")) {
    if (method === "PUT") {
      alertSettings = {
        ...alertSettings,
        configured: true,
        alertEmail: String(body.alertEmail || alertSettings.alertEmail),
        mobileNumber: String(body.mobileNumber || ""),
        smsEnabled: Boolean(body.smsEnabled),
        whatsappEnabled: Boolean(body.whatsappEnabled),
        mediumDelayMinutes: Number(body.mediumDelayMinutes || 5),
        updatedAt: new Date().toISOString(),
      };
    }
    return out(alertSettings);
  }
  if (path.includes("/alert-notifications")) return out(demoNotifications);
  if (path.endsWith("/response-policy")) {
    if (method === "PUT") {
      demoResponsePolicy = {
        ...demoResponsePolicy,
        autoResponseEnabled: Boolean(body.autoResponseEnabled),
        autoBlockSqlInjection: Boolean(body.autoBlockSqlInjection),
        autoBlockNosqlInjection: Boolean(body.autoBlockNosqlInjection),
        autoRollbackPrivilegeAbuse: Boolean(body.autoRollbackPrivilegeAbuse),
        autoBlockAbnormalHigh: Boolean(body.autoBlockAbnormalHigh),
        queryRepeatThreshold: Number(body.queryRepeatThreshold || 2),
        userRepeatThreshold: Number(body.userRepeatThreshold || 3),
        ipRepeatThreshold: Number(body.ipRepeatThreshold || 3),
        windowMinutes: Number(body.windowMinutes || 15),
        updatedAt: new Date().toISOString(),
      };
    }
    return out(demoResponsePolicy);
  }
  if (path.endsWith("/blocklist/unblock-target") && method === "POST") {
    const tType = String(body.targetType || "").toUpperCase();
    const tVal = String(body.targetValue || "").toLowerCase();
    demoBlocks = demoBlocks.map((b) => (b.targetType === tType && b.targetValue.toLowerCase() === tVal ? { ...b, active: false, unblockedAt: new Date().toISOString(), unblockedBy: "demo.owner" } : b));
    return out(blocklistPayload());
  }
  if (path.includes("/blocklist/")) {
    const blockId = path.split("/").pop() ?? "";
    demoBlocks = demoBlocks.map((b) => (b.id === blockId ? { ...b, active: false, unblockedAt: new Date().toISOString(), unblockedBy: "demo.owner" } : b));
    return out(blocklistPayload());
  }
  if (path.endsWith("/blocklist")) {
    if (method === "POST") {
      const rawType = String(body.targetType || "USER").toUpperCase();
      const tType: BlockRule["targetType"] = rawType === "IP" ? "IP" : rawType === "QUERY" ? "QUERY" : "USER";
      demoBlocks = [{
        id: crypto.randomUUID(),
        targetType: tType,
        targetValue: String(body.targetValue || ""),
        reason: body.reason ? String(body.reason) : null,
        blockedBy: "demo.owner",
        active: true,
        autoBlocked: false,
        createdAt: new Date().toISOString(),
        unblockedAt: null,
        unblockedBy: null,
      }, ...demoBlocks];
    }
    return out(blocklistPayload());
  }
  throw new Error(`Demo mode has no data for ${path}`);
}
