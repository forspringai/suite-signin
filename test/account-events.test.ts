// The account-events contract (README.md "Account events"; hub tick vmc and suite-standards section 8).
import { sign } from "@forspring/events";
import { describe, expect, it } from "vitest";

import { billingVerdict, verifyAccountEvent, type AccountEvent } from "../src/account-events.js";
import { SIGNATURE_VECTOR } from "../src/account-events-conformance.js";

const T_MS = SIGNATURE_VECTOR.t * 1000;

function event(overrides: Partial<AccountEvent> = {}): AccountEvent {
  return {
    event: "customer.product_suspended",
    event_id: "evt-1",
    occurred_at: "2026-11-18T11:06:40.000Z",
    product: "exampleproduct",
    customer_id: "acme",
    product_org_id: "acme",
    billing_status: "suspended",
    ...overrides,
  };
}

describe("the signature vector shared with the account's signer", () => {
  it("is accepted, with the signed body parsed", async () => {
    const { header, body, secret } = SIGNATURE_VECTOR;
    expect(await verifyAccountEvent(header, body, [secret], T_MS)).toEqual({ ok: true, event: JSON.parse(body) });
  });

  it("is what the events SDK signs for the same secret, body and time", async () => {
    expect(await sign(SIGNATURE_VECTOR.secret, SIGNATURE_VECTOR.body, T_MS)).toBe(SIGNATURE_VECTOR.header);
  });
});

describe("verifyAccountEvent", () => {
  const secret = "fswh_invented_secret_one";

  it("accepts the previous secret while a rotation lasts", async () => {
    const body = JSON.stringify(event());
    const header = await sign(["fswh_invented_secret_two", secret], body, T_MS);
    expect((await verifyAccountEvent(header, body, [secret], T_MS)).ok).toBe(true);
  });

  it("says why a delivery is refused", async () => {
    const body = JSON.stringify(event());
    const header = await sign(secret, body, T_MS);
    expect(await verifyAccountEvent("", body, [secret], T_MS)).toEqual({ ok: false, reason: "malformed" });
    expect(await verifyAccountEvent(header, body, [], T_MS)).toEqual({ ok: false, reason: "mismatch" });
    expect(await verifyAccountEvent(header, body, [secret], T_MS + 301_000)).toEqual({ ok: false, reason: "stale" });
  });

  it.each([
    ["not JSON", "not json"],
    ["a JSON string", '"customer.product_suspended"'],
    ["null", "null"],
    ["an array", "[]"],
    ["no event", JSON.stringify({ ...event(), event: undefined })],
    ["an empty event id", JSON.stringify(event({ event_id: "" }))],
    ["a number as occurred_at", JSON.stringify({ ...event(), occurred_at: 1795000000 })],
    ["no product", JSON.stringify({ ...event(), product: undefined })],
  ])("refuses a signed body that is %s", async (_name, body) => {
    const header = await sign(secret, body, T_MS);
    expect(await verifyAccountEvent(header, body, [secret], T_MS)).toEqual({ ok: false, reason: "bad_body" });
  });
});

describe("billingVerdict", () => {
  const nothingStored = { status: null, changedAt: null };
  const stored = { status: "active", changedAt: "2026-11-18T11:06:40.000Z" };

  it("applies a newer event with the state, whether it blocks, and the time it happened", () => {
    expect(billingVerdict(event({ occurred_at: "2026-11-18T11:06:40.001Z" }), stored, false)).toEqual({
      verdict: "apply",
      state: "suspended",
      blocked: true,
      occurredAt: "2026-11-18T11:06:40.001Z",
    });
  });

  it("writes the time in the one form a product can compare as text", () => {
    const verdict = billingVerdict(event({ occurred_at: "2026-11-18T11:06:41Z" }), stored, false);
    expect(verdict).toMatchObject({ verdict: "apply", occurredAt: "2026-11-18T11:06:41.000Z" });
  });

  it.each(["2026-11-18T11:06:40.000Z", "2026-11-18T11:06:39.999Z", "2026-11-18T11:06:40Z"])(
    "calls an event of %s stale when the stored state is from 11:06:40",
    (occurred_at) => {
      expect(billingVerdict(event({ occurred_at }), stored, false)).toEqual({ verdict: "stale" });
    },
  );

  it("calls an event the product has already applied a duplicate, however new it is", () => {
    expect(billingVerdict(event({ occurred_at: "2027-01-01T00:00:00.000Z" }), stored, true)).toEqual({ verdict: "duplicate" });
  });

  it.each(["product.switched_off", "person.erased", "customer.updated"])("finds no billing state in %s", (type) => {
    expect(billingVerdict(event({ event: type, billing_status: undefined }), stored, false)).toEqual({ verdict: "none" });
  });

  it("takes no billing state from a person's event that carries a status", () => {
    expect(billingVerdict(event({ event: "product.switched_on", billing_status: "active" }), nothingStored, false)).toEqual({ verdict: "none" });
  });

  it("falls back to the event's status for a customer event whose type says nothing", () => {
    const verdict = billingVerdict(event({ event: "customer.product_paused", billing_status: "suspended" }), nothingStored, false);
    expect(verdict).toMatchObject({ verdict: "apply", state: "suspended", blocked: true });
  });

  it.each(["frozen", "removed", "toString", "", 7])("refuses that fallback for the status %j, which the account does not have", (status) => {
    const paused = { ...event({ event: "customer.product_paused" }), billing_status: status } as AccountEvent;
    expect(billingVerdict(paused, nothingStored, false)).toEqual({ verdict: "refused", reason: "unknown_status" });
  });

  it.each(["yesterday", "2026-11-18", "2026-02-30T10:00:00.000Z", "2026-11-18T11:06:40+01:00", "1"])(
    "refuses %j as the time an event happened",
    (occurred_at) => {
      expect(billingVerdict(event({ occurred_at }), nothingStored, false)).toEqual({ verdict: "refused", reason: "bad_event" });
    },
  );

  it("reads a stored status of the account's own as the state it means", () => {
    const trialing = { status: "trialing", changedAt: null };
    expect(billingVerdict(event({ event: "customer.product_suspended" }), trialing, false)).toMatchObject({ verdict: "apply" });
    const cancelled = { status: "cancelled", changedAt: null };
    expect(billingVerdict(event({ event: "customer.product_suspended" }), cancelled, false)).toEqual({ verdict: "refused", reason: "illegal_transition" });
  });

  it("lets any change replace a stored value it does not know, so a bad row cannot refuse a suspension for ever", () => {
    for (const status of ["unpaid", "constructor"]) {
      expect(billingVerdict(event(), { status, changedAt: null }, false)).toMatchObject({ verdict: "apply", state: "suspended" });
    }
  });

  it("throws on a stored time it cannot read rather than guess the order", () => {
    expect(() => billingVerdict(event(), { status: "active", changedAt: "last week" }, false)).toThrow(TypeError);
  });
});
