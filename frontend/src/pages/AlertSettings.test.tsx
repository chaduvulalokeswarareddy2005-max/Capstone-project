import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { AlertSettingsPage } from "./AlertSettings";

const authState = vi.hoisted(() => ({ role: "ADMIN" }));
const apiMock = vi.hoisted(() => vi.fn());

vi.mock("../auth/AuthContext", () => ({
  useAuth: () => ({
    organizations: [{ organizationId: "org-one", name: "Acme", role: authState.role }],
    activeOrganizationId: "org-one",
  }),
}));

vi.mock("../api/client", () => ({ api: apiMock }));

const defaultPolicy = {
  organizationId: "org-one",
  autoResponseEnabled: true,
  autoBlockSqlInjection: true,
  autoBlockNosqlInjection: true,
  autoRollbackPrivilegeAbuse: true,
  autoBlockAbnormalHigh: true,
  queryRepeatThreshold: 2,
  userRepeatThreshold: 3,
  ipRepeatThreshold: 3,
  windowMinutes: 15,
  updatedBy: null,
  updatedAt: null,
  recentActions: [],
};

const defaultSettings = {
  organizationId: "org-one",
  configured: false,
  alertEmail: "",
  mobileNumber: "",
  emailEnabled: true,
  smsEnabled: false,
  whatsappEnabled: false,
  mediumDelayMinutes: 5,
  updatedBy: null,
  updatedAt: null,
  providers: { emailLive: false, smsLive: false, whatsappLive: false },
};

beforeEach(() => {
  authState.role = "ADMIN";
  apiMock.mockReset();
  apiMock.mockImplementation((path: string) => {
    if (path.includes("/alert-notifications")) return Promise.resolve([]);
    if (path.endsWith("/response-policy")) return Promise.resolve(defaultPolicy);
    if (path.endsWith("/blocklist")) {
      return Promise.resolve({ items: [], pgHbaRules: [], sqlRevokeStatements: [], queryBlockRules: [] });
    }
    return Promise.resolve(defaultSettings);
  });
});

test("requires mandatory email and mobile when SMS/WhatsApp is enabled, and saves alert settings", async () => {
  apiMock.mockImplementation((path: string, init?: RequestInit) => {
    if (init?.method === "PUT") {
      return Promise.resolve({
        ...defaultSettings,
        configured: true,
        alertEmail: "secops@outlook.com",
        mobileNumber: "+919876543210",
        smsEnabled: true,
      });
    }
    if (path.includes("/alert-notifications")) return Promise.resolve([]);
    if (path.endsWith("/response-policy")) return Promise.resolve(defaultPolicy);
    if (path.endsWith("/blocklist")) return Promise.resolve({ items: [], pgHbaRules: [], sqlRevokeStatements: [], queryBlockRules: [] });
    return Promise.resolve(defaultSettings);
  });

  render(<AlertSettingsPage />);
  const emailField = await screen.findByLabelText(/admin email address/i);
  fireEvent.click(screen.getByRole("button", { name: "Save alert settings" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/email address is mandatory/i);

  fireEvent.change(emailField, { target: { value: "secops@outlook.com" } });
  fireEvent.click(screen.getByLabelText(/sms alerts/i));
  fireEvent.click(screen.getByRole("button", { name: "Save alert settings" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/enter a mobile number/i);

  fireEvent.change(screen.getByLabelText(/mobile number/i), { target: { value: "+919876543210" } });
  fireEvent.click(screen.getByRole("button", { name: "Save alert settings" }));

  await waitFor(() => {
    expect(apiMock).toHaveBeenCalledWith(
      "/api/organizations/org-one/alert-settings",
      expect.objectContaining({ method: "PUT" }),
    );
  });
  expect(await screen.findByRole("status")).toHaveTextContent(/alert notification settings saved/i);
});

test("allows admin to optionally block a user and generates rules", async () => {
  apiMock.mockImplementation((path: string, init?: RequestInit) => {
    if (path.endsWith("/blocklist") && init?.method === "POST") {
      return Promise.resolve({
        items: [
          {
            id: "b1",
            targetType: "USER",
            targetValue: "intruder",
            reason: "SQLi",
            blockedBy: "admin",
            active: true,
            createdAt: "2026-12-03T10:00:00Z",
            unblockedAt: null,
            unblockedBy: null,
          },
        ],
        pgHbaRules: [],
        sqlRevokeStatements: ['ALTER ROLE "intruder" NOLOGIN;'],
      });
    }
    if (path.includes("/alert-notifications")) return Promise.resolve([]);
    if (path.endsWith("/response-policy")) return Promise.resolve(defaultPolicy);
    if (path.endsWith("/blocklist")) return Promise.resolve({ items: [], pgHbaRules: [], sqlRevokeStatements: [], queryBlockRules: [] });
    return Promise.resolve(defaultSettings);
  });

  render(<AlertSettingsPage />);
  const targetInput = await screen.findByPlaceholderText(/app_user or intruder/i);
  fireEvent.change(targetInput, { target: { value: "intruder" } });
  fireEvent.click(screen.getByRole("button", { name: "Add block rule" }));

  expect(await screen.findByText(/ALTER ROLE "intruder" NOLOGIN;/)).toBeInTheDocument();
});

test("allows admin to save automatic response policy and unblock auto-blocked entries", async () => {
  apiMock.mockImplementation((path: string, init?: RequestInit) => {
    if (path.endsWith("/response-policy") && init?.method === "PUT") {
      return Promise.resolve({ ...defaultPolicy, userRepeatThreshold: 4 });
    }
    if (path.endsWith("/response-policy")) return Promise.resolve(defaultPolicy);
    if (path.includes("/blocklist/b-auto") && init?.method === "DELETE") {
      return Promise.resolve({ items: [], pgHbaRules: [], sqlRevokeStatements: [], queryBlockRules: [] });
    }
    if (path.endsWith("/blocklist")) {
      return Promise.resolve({
        items: [
          {
            id: "b-auto",
            targetType: "IP",
            targetValue: "10.0.0.5",
            reason: "Auto-blocked IP after 3 threat detections",
            blockedBy: "AUTO_RESPONSE",
            autoBlocked: true,
            active: true,
            createdAt: "2026-12-13T10:00:00Z",
            unblockedAt: null,
            unblockedBy: null,
          },
        ],
        pgHbaRules: ["host all all 10.0.0.5/32 reject"],
        sqlRevokeStatements: [],
        queryBlockRules: [],
      });
    }
    if (path.includes("/alert-notifications")) {
      return Promise.resolve([
        {
          id: "n-suppressed",
          eventId: "e-1",
          threatClass: "SQL_INJECTION",
          riskBand: "CRITICAL",
          riskScore: 0.78,
          channel: "EMAIL",
          recipient: "secops@outlook.com",
          dispatchMode: "DELAYED",
          status: "SUPPRESSED",
          scheduledFor: "2026-12-13T10:00:00Z",
          sentAt: null,
          subject: "[IDSF CRITICAL] SQL_INJECTION",
          summary: null,
          errorMessage: "Suppressed by 5m email cooldown",
          suppressedCount: 0,
          createdAt: "2026-12-13T10:00:00Z",
        },
      ]);
    }
    return Promise.resolve(defaultSettings);
  });

  render(<AlertSettingsPage />);
  const userRepeatInput = await screen.findByLabelText(/block user after threats/i);
  fireEvent.change(userRepeatInput, { target: { value: "4" } });
  fireEvent.click(screen.getByRole("button", { name: "Save response policy" }));
  expect(await screen.findByRole("status")).toHaveTextContent(/automatic response and repeat-offender blocking policy saved/i);

  expect(screen.getByText("Auto-blocked")).toBeInTheDocument();
  expect(screen.getByText("SUPPRESSED")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Unblock" }));
  await waitFor(() => {
    expect(apiMock).toHaveBeenCalledWith(
      "/api/organizations/org-one/blocklist/b-auto",
      expect.objectContaining({ method: "DELETE" }),
    );
  });
});
