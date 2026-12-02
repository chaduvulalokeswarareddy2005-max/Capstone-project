import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { DataRetentionPage } from "./DataRetention";

const authState = vi.hoisted(() => ({ role: "OWNER" }));
const apiMock = vi.hoisted(() => vi.fn());

vi.mock("../auth/AuthContext", () => ({
  useAuth: () => ({
    organizations: [{ organizationId: "org-one", name: "Acme", role: authState.role }],
    activeOrganizationId: "org-one",
  }),
}));

vi.mock("../api/client", () => ({ api: apiMock }));

const policy = {
  organizationId: "org-one",
  retentionDays: 365,
  legalHold: false,
  enforcementEnabled: false,
};

const preview = {
  organizationId: "org-one",
  retentionDays: 365,
  legalHold: false,
  cutoff: "2025-01-01T00:00:00Z",
  dryRun: true,
  enforcementEnabled: false,
  totalRecords: 3,
  records: {
    monitoredEvents: 1,
    detectionResults: 1,
    riskAssessments: 0,
    responseDecisions: 0,
    connectorEvents: 1,
    tenantAuditRecords: 0,
    auditRecords: 0,
  },
};

beforeEach(() => {
  authState.role = "OWNER";
  apiMock.mockReset();
  apiMock.mockImplementation((path: string) => {
    if (path.endsWith("/preview")) return Promise.resolve(preview);
    return Promise.resolve(policy);
  });
});

test("hides retention settings from organization analysts", () => {
  authState.role = "ANALYST";
  render(<DataRetentionPage />);

  expect(screen.getByText(/owner or admin access is required/i)).toBeInTheDocument();
  expect(apiMock).not.toHaveBeenCalled();
});

test("shows organization preview and rejects out-of-range values before saving", async () => {
  render(<DataRetentionPage />);

  expect(await screen.findByText("Acme")).toBeInTheDocument();
  expect(screen.getByText("3", { selector: "strong" })).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Days to retain"), { target: { value: "29" } });
  fireEvent.click(screen.getByRole("button", { name: "Save retention" }));

  expect(await screen.findByRole("alert")).toHaveTextContent("30 to 365 days");
  expect(apiMock).not.toHaveBeenCalledWith(
    "/api/organizations/org-one/settings/data-retention",
    expect.objectContaining({ method: "PATCH" }),
  );
});

test("saves an in-range organization policy and refreshes the preview", async () => {
  apiMock.mockImplementation((path: string, init?: RequestInit) => {
    if (init?.method === "PATCH") return Promise.resolve({ ...policy, retentionDays: 120 });
    if (path.endsWith("/preview")) return Promise.resolve({ ...preview, retentionDays: 120 });
    return Promise.resolve(policy);
  });
  render(<DataRetentionPage />);
  const field = await screen.findByLabelText("Days to retain");
  fireEvent.change(field, { target: { value: "120" } });
  fireEvent.click(screen.getByRole("button", { name: "Save retention" }));

  expect(await screen.findByRole("status")).toHaveTextContent("policy saved");
  await waitFor(() => {
    expect(apiMock).toHaveBeenCalledWith(
      "/api/organizations/org-one/settings/data-retention",
      expect.objectContaining({ method: "PATCH", body: JSON.stringify({ retentionDays: 120 }) }),
    );
  });
});
