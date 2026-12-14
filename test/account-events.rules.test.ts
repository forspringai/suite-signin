// Rules that must hold in every case. The expected answers are typed from the documents (PulseSpring
// tick 1aa's table, suite-standards section 8, the account's receiving-events contract), never read
// back from the module's own data.
import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";

import { billingTransitionAllowed, billingVerdict, verifyAccountEvent, type AccountEvent, type BillingState } from "../src/account-events.js";

const STATES: BillingState[] = ["active", "suspended", "cancelled", "removed"];

// Tick 1aa: same->same, active->suspended|cancelled|removed, suspended->active|cancelled|removed,
// cancelled->active|removed, removed->active.
const LEGAL = new Set([
  "active>active",
  "active>suspended",
  "active>cancelled",
  "active>removed",
  "suspended>suspended",
  "suspended>active",
  "suspended>cancelled",
  "suspended>removed",
  "cancelled>cancelled",
  "cancelled>active",
  "cancelled>removed",
  "removed>removed",
  "removed>active",
]);

/** The event the account sends to bring an org into each state. */
const EVENT_FOR: Record<BillingState, string[]> = {
  active: ["customer.product_added", "customer.product_resumed"],
  suspended: ["customer.product_suspended"],
  cancelled: ["customer.product_cancelled"],
  removed: ["customer.product_removed"],
};

function at(second: number): string {
  return new Date(Date.UTC(2026, 10, 18, 11, 0, second)).toISOString();
}

function event(type: string, second: number, billing_status?: unknown): AccountEvent {
  return { event: type, event_id: `evt-${second}`, occurred_at: at(second), product: "exampleproduct", billing_status } as AccountEvent;
}

describe("an org's billing state changes only along the transition table", () => {
  it("holds for all 16 pairs of states", () => {
    let pairs = 0;
    for (const from of STATES) {
      for (const to of STATES) {
        pairs += 1;
        const legal = LEGAL.has(`${from}>${to}`);
        expect(billingTransitionAllowed(from, to), `${from}>${to}`).toBe(legal);
        for (const type of EVENT_FOR[to]) {
          const verdict = billingVerdict(event(type, 2), { status: from, changedAt: at(1) }, false);
          expect(verdict.verdict, `${type} on ${from}`).toBe(legal ? "apply" : "refused");
        }
        // A refusal may never be what keeps an org let in.
        if (!legal) expect(from).not.toBe("active");
      }
    }
    expect(pairs).toBe(16);
  });
});

describe("the state an event means comes from its type, whatever status it carries", () => {
  const TYPES: Record<string, BillingState | null> = {
    "customer.product_added": "active",
    "customer.product_removed": "removed",
    "customer.product_suspended": "suspended",
    "customer.product_resumed": "active",
    "customer.product_cancelled": "cancelled",
    "product.switched_off": null,
    "product.switched_on": null,
    "person.erased": null,
    "person.updated": null,
    "customer.updated": null,
  };
  const CARRIED = [undefined, null, "none", "pending", "trialing", "active", "past_due", "suspended", "cancelled", "removed", "frozen", ""];

  it("holds for every event type with every status of the account's and some that are not", () => {
    for (const [type, state] of Object.entries(TYPES)) {
      for (const carried of CARRIED) {
        const verdict = billingVerdict(event(type, 1, carried), { status: null, changedAt: null }, false);
        const expected = state === null ? { verdict: "none" } : { verdict: "apply", state, blocked: state !== "active", occurredAt: at(1) };
        expect(verdict, `${type} carrying ${String(carried)}`).toEqual(expected);
      }
    }
  });
});

function permutations<T>(items: T[]): T[][] {
  if (items.length <= 1) return [items];
  return items.flatMap((first, i) => permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((rest) => [first, ...rest]));
}

/** Every sequence of states the account can take an org through, one legal step at a time. */
function histories(from: BillingState, length: number): BillingState[][] {
  if (length === 0) return [[]];
  return STATES.filter((to) => LEGAL.has(`${from}>${to}`)).flatMap((to) => histories(to, length - 1).map((rest) => [to, ...rest]));
}

/** A product's receiver: apply what the verdict says, and deliver a refused event again later, as the account does. */
function deliver(start: BillingState, deliveries: AccountEvent[]): BillingState {
  let stored: { status: string; changedAt: string | null } = { status: start, changedAt: null };
  const seen = new Set<string>();
  let queue = deliveries;
  for (let round = 0; queue.length > 0 && round <= deliveries.length; round += 1) {
    const refused: AccountEvent[] = [];
    for (const next of queue) {
      const verdict = billingVerdict(next, stored, seen.has(next.event_id));
      if (verdict.verdict === "refused") {
        refused.push(next);
        continue;
      }
      if (verdict.verdict === "apply") stored = { status: verdict.state, changedAt: verdict.occurredAt };
      seen.add(next.event_id);
    }
    queue = refused;
  }
  return stored.status as BillingState;
}

describe("whatever order one org's events arrive in, it ends in the state of the newest", () => {
  // One case per starting state and first step: fewer, larger cases ran past the runner's time limit on a busy machine.
  const firstSteps = STATES.flatMap((start) => histories(start, 1).map(([first]) => [start, first!] as const));

  it.each(firstSteps)("holds for every history of up to 5 events from %s whose first leads to %s, in every delivery order", (start, first) => {
    let orders = 0;
    for (let length = 1; length <= 5; length += 1) {
      for (const rest of histories(first, length - 1)) {
        const history = [first, ...rest];
        const events = history.map((state, i) => event(EVENT_FOR[state][i % EVENT_FOR[state].length]!, i + 1));
        for (const order of permutations(events)) {
          orders += 1;
          // Each event twice over: the account delivers at least once.
          const got = deliver(start, [...order, ...order]);
          if (got !== history.at(-1)) expect.fail(`${start}, ${order.map((e) => `${e.event}@${e.occurred_at}`).join(", ")}: ended ${got}`);
        }
      }
    }
    expect(orders).toBeGreaterThan(1_000);
  });
});

/** mulberry32: a fixed seed gives the same cases on every run. */
function random(seed: number): () => number {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("a delivery is accepted only when a held secret signed exactly that body within five minutes", () => {
  const SEED = 0x5ca1ab1e;
  const CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789 ._-{}"\\æøå€😀';

  it("holds for 2000 generated deliveries", async () => {
    const next = random(SEED);
    const int = (max: number) => Math.floor(next() * max);
    const chars = [...CHARS];
    const text = (max: number) => Array.from({ length: 1 + int(max) }, () => chars[int(chars.length)]).join("");
    const tally = { accepted: 0, mismatch: 0, stale: 0 };
    for (let i = 0; i < 2000; i += 1) {
      const signingSecret = `fswh_${text(20)}`;
      const body = JSON.stringify({ event: "customer.updated", event_id: `evt-${i}`, occurred_at: at(1), product: "exampleproduct", name: text(40) });
      const t = 1_700_000_000 + int(200_000_000);
      const v1 = createHmac("sha256", signingSecret).update(`${t}.${body}`).digest("hex");
      const header = int(2) === 0 ? `t=${t},v1=${v1}` : `t=${t},v1=${"0".repeat(64)},v1=${v1}`;

      const age = [0, int(301), 300, 301, -300, -301, 301 + int(100_000)][int(7)]!;
      const held = int(5) !== 0;
      const changed = int(4) === 0;
      const secrets = held ? (int(2) === 0 ? [signingSecret] : ["fswh_other", signingSecret]) : ["fswh_other", `${signingSecret}x`];
      const sent = changed ? body.replace(`evt-${i}`, `evt-${i + 1}`) : body;

      const got = await verifyAccountEvent(header, sent, secrets, (t + age) * 1000);
      if (!held || changed) {
        tally.mismatch += 1;
        expect(got, `case ${i}`).toEqual({ ok: false, reason: "mismatch" });
      } else if (Math.abs(age) > 300) {
        tally.stale += 1;
        expect(got, `case ${i}`).toEqual({ ok: false, reason: "stale" });
      } else {
        tally.accepted += 1;
        expect(got, `case ${i}`).toEqual({ ok: true, event: JSON.parse(body) });
      }
    }
    for (const count of Object.values(tally)) expect(count).toBeGreaterThan(200);
  });
});
