// The rules every suite product applies to the account's billing events (suite-standards section 8).
// Each product keeps its own storage and its own database guard; nothing here reads or writes.
import { verify } from "@forspring/events";

export const ACCOUNT_EVENT_TYPES = [
  "product.switched_off",
  "product.switched_on",
  "person.erased",
  "person.updated",
  "customer.updated",
  "customer.product_added",
  "customer.product_removed",
  "customer.product_suspended",
  "customer.product_resumed",
  "customer.product_cancelled",
] as const;
export type AccountEventType = (typeof ACCOUNT_EVENT_TYPES)[number];

/** A product's billing status at the account. */
export const BILLING_STATUSES = ["none", "pending", "trialing", "active", "past_due", "suspended", "cancelled"] as const;
export type BillingStatus = (typeof BILLING_STATUSES)[number];

/** What a product stores for an org. `removed` comes only from an event type, never from a status. */
export const BILLING_STATES = ["active", "suspended", "cancelled", "removed"] as const;
export type BillingState = (typeof BILLING_STATES)[number];

/** The state an event type means on its own. A type not listed says nothing. */
export const STATE_OF_EVENT: Readonly<Partial<Record<AccountEventType, BillingState>>> = {
  "customer.product_added": "active",
  "customer.product_removed": "removed",
  "customer.product_suspended": "suspended",
  "customer.product_resumed": "active",
  "customer.product_cancelled": "cancelled",
};

/** The account refuses people only when suspended or cancelled; every other status lets them in. */
export const STATE_OF_STATUS: Readonly<Record<BillingStatus, BillingState>> = {
  none: "active",
  pending: "active",
  trialing: "active",
  active: "active",
  past_due: "active",
  suspended: "suspended",
  cancelled: "cancelled",
};

/**
 * `removed -> active` is allowed, here and nowhere else: a product added to the customer again sends
 * customer.product_added. Every pair left out starts from a blocked state, so refusing one never
 * leaves an org let in.
 */
export const BILLING_TRANSITIONS: Readonly<Record<BillingState, readonly BillingState[]>> = {
  active: ["active", "suspended", "cancelled", "removed"],
  suspended: ["suspended", "active", "cancelled", "removed"],
  cancelled: ["cancelled", "active", "removed"],
  removed: ["removed", "active"],
};

export function billingTransitionAllowed(from: BillingState, to: BillingState): boolean {
  return BILLING_TRANSITIONS[from].includes(to);
}

/** The state a stored value or an account status stands for, or null when it is neither. */
export function billingStateOf(value: unknown): BillingState | null {
  if ((BILLING_STATES as readonly unknown[]).includes(value)) return value as BillingState;
  return (BILLING_STATUSES as readonly unknown[]).includes(value) ? STATE_OF_STATUS[value as BillingStatus] : null;
}

/** The signed body. The account may add fields, so unknown ones pass through. */
export interface AccountEvent {
  /** An `AccountEventType`, or one the account has added since this version. */
  event: string;
  /** The same on every delivery of one event. Dedupe on this: the id header is not signed. */
  event_id: string;
  occurred_at: string;
  /** The product the event is for. A receiver ignores another product's. */
  product: string;
  billing_status?: string | null;
  sub?: string;
  customer_id?: string | null;
  product_org_id?: string | null;
  name?: string;
  [field: string]: unknown;
}

export type VerifiedAccountEvent =
  | { ok: true; event: AccountEvent }
  | { ok: false; reason: "malformed" | "mismatch" | "stale" | "bad_body" };

function parseEvent(rawBody: string): AccountEvent | null {
  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (typeof body !== "object" || body === null) return null;
  const fields = body as Record<string, unknown>;
  const required = ["event", "event_id", "occurred_at", "product"];
  return required.every((name) => typeof fields[name] === "string" && fields[name] !== "") ? (body as AccountEvent) : null;
}

/**
 * The `X-Forspring-Signature` header over the raw body, read before any parsing. `secrets` holds the
 * current one and, during a rotation, the previous one; `nowMs` is `Date.now()`.
 */
export async function verifyAccountEvent(
  header: string,
  rawBody: string,
  secrets: readonly string[],
  nowMs: number,
): Promise<VerifiedAccountEvent> {
  const signature = await verify(header, rawBody, secrets, nowMs);
  if (!signature.ok) return signature;
  const event = parseEvent(rawBody);
  return event ? { ok: true, event } : { ok: false, reason: "bad_body" };
}

/** What the product has stored for the org. Both are null before the first billing event. */
export interface StoredBilling {
  status: string | null;
  /** `occurredAt` of the event that set `status`. */
  changedAt: string | null;
}

export type BillingVerdict =
  /** Write `state` and `occurredAt`; `blocked` says whether the org's people and work are refused. */
  | { verdict: "apply"; state: BillingState; blocked: boolean; occurredAt: string }
  /** The product already applied this event id. */
  | { verdict: "duplicate" }
  /** No newer than the stored state. */
  | { verdict: "stale" }
  /** The event carries no billing state. */
  | { verdict: "none" }
  /** Answer non-2xx and do not record the event id, so the account delivers it again. */
  | { verdict: "refused"; reason: "unknown_status" | "illegal_transition" | "bad_event" };

const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

/** Milliseconds for a UTC ISO 8601 time, or null. A day the month does not have is refused, not rolled over. */
function parseUtc(text: string): number | null {
  if (!UTC_TIME.test(text)) return null;
  const ms = Date.parse(text);
  return Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 19) !== text.slice(0, 19) ? null : ms;
}

/**
 * What a verified event does to an org. `seen` is whether the product has already applied or ignored
 * this `event_id`. The type decides the state whatever `billing_status` says; the status counts only
 * for a customer event type this version does not know.
 */
export function billingVerdict(event: AccountEvent, stored: StoredBilling, seen: boolean): BillingVerdict {
  if (seen) return { verdict: "duplicate" };

  let state = Object.hasOwn(STATE_OF_EVENT, event.event) ? STATE_OF_EVENT[event.event as AccountEventType] : undefined;
  if (state === undefined) {
    const status: unknown = event.billing_status;
    const known = (ACCOUNT_EVENT_TYPES as readonly string[]).includes(event.event);
    if (known || !event.event.startsWith("customer.") || status === undefined || status === null) return { verdict: "none" };
    if (!(BILLING_STATUSES as readonly unknown[]).includes(status)) return { verdict: "refused", reason: "unknown_status" };
    state = STATE_OF_STATUS[status as BillingStatus];
  }

  const occurred = parseUtc(event.occurred_at);
  if (occurred === null) return { verdict: "refused", reason: "bad_event" };

  if (stored.changedAt !== null) {
    const changed = Date.parse(stored.changedAt);
    if (Number.isNaN(changed)) throw new TypeError("billingVerdict: stored.changedAt is not a time");
    if (occurred <= changed) return { verdict: "stale" };
  }

  // A stored value nobody knows holds no rule: refusing on it would refuse every suspension too.
  const from = billingStateOf(stored.status);
  if (from !== null && !billingTransitionAllowed(from, state)) return { verdict: "refused", reason: "illegal_transition" };

  return { verdict: "apply", state, blocked: state !== "active", occurredAt: new Date(occurred).toISOString() };
}
