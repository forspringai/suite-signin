// The conformance fixture a product runs against its receiver (hub tick vmc: "a conformance fixture
// per product"), run here against the smallest receiver the README describes.
import { sign } from "@forspring/events";
import { describe, expect, it } from "vitest";

import { billingVerdict, verifyAccountEvent } from "../src/account-events.js";
import { conformanceCases, type ConformanceCase } from "../src/account-events-conformance.js";

const SECRET = "fswh_invented_conformance_secret";
const NOW = 1_795_000_000_000;

describe("conformance fixture", () => {
  const cases = conformanceCases({ product: "exampleproduct", orgId: "acme" });

  it.each(cases.map((c) => [c.name, c] as const))("%s", async (_name, scenario: ConformanceCase) => {
    let stored = { ...scenario.start };
    const seen = new Set<string>();
    for (const delivery of scenario.deliveries) {
      const body = JSON.stringify(delivery.event);
      const verified = await verifyAccountEvent(await sign(SECRET, body, NOW), body, [SECRET], NOW);
      if (!verified.ok) return expect.fail(verified.reason);
      let accepted = true;
      if (verified.event.product === "exampleproduct") {
        const verdict = billingVerdict(verified.event, stored, seen.has(verified.event.event_id));
        if (verdict.verdict === "refused") accepted = false;
        if (verdict.verdict === "apply") stored = { status: verdict.state, changedAt: verdict.occurredAt };
      }
      if (accepted) seen.add(verified.event.event_id);
      expect(accepted, verified.event.event_id).toBe(delivery.accepted);
      expect(stored.status, verified.event.event_id).toBe(delivery.status);
    }
  });

  it("names the product and org it was asked for, with an id no two deliveries of different events share", () => {
    const events = conformanceCases({ product: "otherproduct", orgId: "globex" }).flatMap((c) => c.deliveries.map((d) => d.event));
    expect(events.filter((e) => e.product === "otherproduct").length).toBeGreaterThan(0);
    expect(events.every((e) => e.product_org_id === undefined || e.product_org_id === "globex")).toBe(true);
    const bodies = new Map<string, string>();
    for (const e of events) {
      expect(bodies.get(e.event_id) ?? JSON.stringify(e)).toBe(JSON.stringify(e));
      bodies.set(e.event_id, JSON.stringify(e));
    }
  });
});
