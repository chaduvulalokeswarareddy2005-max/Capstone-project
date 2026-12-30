import { mockApi } from "../demo/mock";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "";
export const DEMO_MODE = import.meta.env.VITE_DEMO_MODE === "true";

export function setActiveOrganizationId(id: string): void {
  localStorage.setItem("idsf_active_organization_id", id);
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (DEMO_MODE) {
    return mockApi<T>(path, init);
  }
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  const organizationId = localStorage.getItem("idsf_active_organization_id");
  if (organizationId) {
    headers.set("X-Organization-ID", organizationId);
  }
  const response = await fetch(`${API_BASE}${path}`, { ...init, headers, credentials: "include" });
  if (response.status === 401) {
    if (path !== "/api/auth/session") {
      window.dispatchEvent(new Event("idsf:unauthorized"));
    }
    throw new Error("Unauthorized");
  }
  if (!response.ok) {
    let detail = "";
    try {
      const body = (await response.json()) as { message?: string; detail?: string };
      detail = body.message || body.detail || "";
    } catch {
      /* response had no JSON body */
    }
    if (response.status === 429) throw new Error("Too many attempts. Please wait a moment and try again.");
    throw new Error(detail || `Request failed (${response.status})`);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export type EventSummary = {
  id: string;
  eventTime: string;
  dbUser: string;
  dbRole: string;
  clientAddr?: string | null;
  sourceDatabase: string;
  assetName: string;
  operationType: string | null;
  threatClass: string | null;
  evidenceSufficiency: "INSUFFICIENT" | "SUPPORTED_RULE_MATCH" | "NO_INDICATORS_MATCHED" | null;
  riskScore: number | null;
  riskBand: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | null;
  riskBandQualification: "UNQUALIFIED_INSUFFICIENT_EVIDENCE" | "QUALIFIED_RULE_MATCH" | "QUALIFIED_NO_INDICATORS" | null;
  detectionRuleId: string | null;
  detectionExplanation: string | null;
  modelVersion: string | null;
  recommendedAction: string | null;
  executed: boolean;
  blocked?: boolean;
  rationale?: string | null;
};

export type EventDetail = EventSummary & {
  sourceEventId: string | null;
  databaseId: string | null;
  connectorId: string | null;
  sourceDatabase: string;
  objectType: string | null;
  operationType: string | null;
  sessionId: string | null;
  clientAddr: string | null;
  assetSensitivity: number | null;
  queryMetadata: string;
  fixtureLabel: string | null;
  ruleScore: number | null;
  anomalyScore: number | null;
  combinedScore: number | null;
  roleFactor: number | null;
  ruleConfidenceFactor: number | null;
  assetSensitivityFactor: number | null;
  impactFactor: number | null;
  riskBand: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | null;
  detectionRuleId: string | null;
  detectionExplanation: string | null;
  modelVersion: string | null;
  enforcementEnabled: boolean;
  rationale: string | null;
};

export type AuditEntry = {
  id: string;
  createdAt: string;
  actorUsername: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: string;
};

export type RetentionPolicy = {
  organizationId: string;
  retentionDays: number;
  legalHold: boolean;
  enforcementEnabled: boolean;
};

export type RetentionPreview = {
  organizationId: string;
  retentionDays: number;
  legalHold: boolean;
  cutoff: string;
  dryRun: boolean;
  enforcementEnabled: boolean;
  totalRecords: number;
  records: {
    monitoredEvents: number;
    detectionResults: number;
    riskAssessments: number;
    responseDecisions: number;
    connectorEvents: number;
    tenantAuditRecords: number;
    auditRecords: number;
  };
};

export type Connector = {
  id: string;
  databaseId: string;
  version: string;
  status: string;
  enrolledAt: string;
  lastHeartbeatAt: string | null;
  monitoringStatus: string;
  lastEventAt: string | null;
  parsingErrorCount: number;
  logGapCount: number;
  duplicateEventCount: number;
  healthStatus: string;
};

export type MonitoredDatabase = {
  id: string;
  name: string;
  databaseType: string;
  state: string;
  retentionDays: number;
  createdAt: string;
};

export type AlertSettings = {
  organizationId: string;
  configured: boolean;
  alertEmail: string;
  mobileNumber: string;
  emailEnabled: boolean;
  smsEnabled: boolean;
  whatsappEnabled: boolean;
  mediumDelayMinutes: number;
  updatedBy: string | null;
  updatedAt: string | null;
  providers: {
    emailLive: boolean;
    smsLive: boolean;
    whatsappLive: boolean;
  };
};

export type AlertNotification = {
  id: string;
  eventId: string | null;
  threatClass: string;
  riskBand: string;
  riskScore: number;
  channel: "EMAIL" | "SMS" | "WHATSAPP";
  recipient: string;
  dispatchMode: "IMMEDIATE" | "DELAYED";
  status: "PENDING" | "SENT" | "SIMULATED" | "FAILED" | "SUPPRESSED";
  scheduledFor: string;
  sentAt: string | null;
  subject: string | null;
  summary: string | null;
  errorMessage: string | null;
  suppressedCount?: number;
  createdAt: string;
};

export type BlockRule = {
  id: string;
  targetType: "USER" | "IP" | "QUERY";
  targetValue: string;
  reason: string | null;
  blockedBy: string;
  active: boolean;
  autoBlocked?: boolean;
  triggerCount?: number;
  expiresAt?: string | null;
  expired?: boolean;
  createdAt: string;
  unblockedAt: string | null;
  unblockedBy: string | null;
};

export type BlocklistResponse = {
  items: BlockRule[];
  pgHbaRules: string[];
  sqlRevokeStatements: string[];
  queryBlockRules?: string[];
};

export type AutoResponseAction = {
  id: string;
  eventId: string | null;
  threatClass: string;
  riskBand: string;
  riskScore: number;
  actionTaken: string;
  executed: boolean;
  dbUser: string;
  clientAddr: string | null;
  queryPattern: string | null;
  autoBlockedTargets: string | null;
  triggerReason: string;
  createdAt: string;
};

export type ResponsePolicy = {
  organizationId: string;
  autoResponseEnabled: boolean;
  autoBlockSqlInjection: boolean;
  autoBlockNosqlInjection: boolean;
  autoRollbackPrivilegeAbuse: boolean;
  autoBlockAbnormalHigh: boolean;
  queryRepeatThreshold: number;
  userRepeatThreshold: number;
  ipRepeatThreshold: number;
  windowMinutes: number;
  updatedBy: string | null;
  updatedAt: string | null;
  recentActions: AutoResponseAction[];
};
