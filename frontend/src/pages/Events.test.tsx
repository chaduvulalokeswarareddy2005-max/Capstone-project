import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { EventsPage } from "./Events";

const apiMock = vi.hoisted(() => vi.fn());

vi.mock("../api/client", () => ({ api: apiMock }));

beforeEach(() => {
  apiMock.mockReset();
  apiMock.mockResolvedValue([
    {
      id: "event-one",
      eventTime: "2026-03-15T12:34:56Z",
      dbUser: "reporting_ro",
      dbRole: "reporting_ro",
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
  ]);
});

test("lists events with classification and risk, and filters them", async () => {
  render(
    <MemoryRouter>
      <EventsPage />
    </MemoryRouter>,
  );

  expect(await screen.findByText("production-ledger")).toBeInTheDocument();
  expect(screen.getByText("UNKNOWN")).toBeInTheDocument();
  expect(screen.getByText("0.17")).toBeInTheDocument();
  expect(screen.getByText("Low")).toBeInTheDocument();
  expect(screen.getByText(/1 of 1 events/i)).toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("Risk level"), { target: { value: "CRITICAL" } });
  expect(await screen.findByText(/no events to show/i)).toBeInTheDocument();
});
