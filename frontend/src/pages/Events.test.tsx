import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { EventsPage } from "./Events";

const apiMock = vi.hoisted(() => vi.fn());

vi.mock("../api/client", () => ({ api: apiMock }));
vi.mock("../auth/AuthContext", () => ({
  useAuth: () => ({
    organizations: [{ organizationId: "org-one", name: "Acme", role: "OWNER" }],
    activeOrganizationId: "org-one",
  }),
}));

beforeEach(() => {
  apiMock.mockReset();
  apiMock.mockResolvedValue([
    {
      id: "event-one",
      eventTime: "2026-03-15T12:34:56Z",
      dbUser: "reporting_ro",
      dbRole: "reporting_ro",
      clientAddr: "10.0.0.5",
      sourceDatabase: "production-ledger",
      assetName: "public.accounts",
      operationType: "SELECT",
      threatClass: "UNKNOWN",
      evidenceSufficiency: "INSUFFICIENT",
      riskScore: 0.17,
      riskBand: "LOW",
      riskBandQualification: "UNQUALIFIED_INSUFFICIENT_EVIDENCE",
      detectionRuleId: "INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE",
      detectionExplanation: "No supported high-confidence deterministic threat rule matched; threat classification is unknown.",
      modelVersion: "rules-v1",
      recommendedAction: "MONITOR",
      executed: false,
    },
    {
      id: "event-two",
      eventTime: "2026-03-15T12:35:56Z",
      dbUser: "repeat_actor",
      dbRole: "repeat_actor",
      clientAddr: "10.30.0.99",
      sourceDatabase: "shopdb",
      assetName: "customers",
      operationType: "SELECT",
      threatClass: "BENIGN",
      evidenceSufficiency: "NO_INDICATORS_MATCHED",
      riskScore: 0.23,
      riskBand: "LOW",
      riskBandQualification: "QUALIFIED_NO_INDICATORS",
      detectionRuleId: "NO_THREAT_INDICATORS",
      detectionExplanation: "No threat indicators matched.",
      modelVersion: "rules-v1",
      recommendedAction: "BLOCK_QUERY",
      executed: true,
      blocked: true,
      rationale: "Response: BLOCK_QUERY because user repeat_actor is on the blocklist (class remains BENIGN).",
    },
  ]);
});

test("lists events with classification, risk, Applied in IDSF badge, blocklist rationale, and filters them", async () => {
  render(
    <MemoryRouter>
      <EventsPage />
    </MemoryRouter>,
  );

  expect(await screen.findByText("production-ledger")).toBeInTheDocument();
  expect(screen.getByText("UNKNOWN")).toBeInTheDocument();
  expect(screen.getByText("Applied in IDSF")).toHaveAttribute(
    "title",
    "Recorded in the IDSF control plane. Nothing is terminated inside PostgreSQL.",
  );
  expect(
    screen.getByText("Response: BLOCK_QUERY because user repeat_actor is on the blocklist (class remains BENIGN)."),
  ).toBeInTheDocument();
  expect(screen.getByText(/2 of 2 events/i)).toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("Risk level"), { target: { value: "CRITICAL" } });
  expect(await screen.findByText(/no events to show/i)).toBeInTheDocument();
});
