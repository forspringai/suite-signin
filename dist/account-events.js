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
];
/** A product's billing status at the account. */
export const BILLING_STATUSES = ["none", "pending", "trialing", "active", "past_due", "suspended", "cancelled"];
/** What a product stores for an org. `removed` comes only from an event type, never from a status. */
export const BILLING_STATES = ["active", "suspended", "cancelled", "removed"];
/** The state an event type means on its own. A type not listed says nothing. */
export const STATE_OF_EVENT = {
    "customer.product_added": "active",
    "customer.product_removed": "removed",
    "customer.product_suspended": "suspended",
    "customer.product_resumed": "active",
    "customer.product_cancelled": "cancelled",
};
/** The account refuses people only when suspended or cancelled; every other status lets them in. */
export const STATE_OF_STATUS = {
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
export const BILLING_TRANSITIONS = {
    active: ["active", "suspended", "cancelled", "removed"],
    suspended: ["suspended", "active", "cancelled", "removed"],
    cancelled: ["cancelled", "active", "removed"],
    removed: ["removed", "active"],
};
export function billingTransitionAllowed(from, to) {
    return BILLING_TRANSITIONS[from].includes(to);
}
/** The state a stored value or an account status stands for, or null when it is neither. */
export function billingStateOf(value) {
    if (BILLING_STATES.includes(value))
        return value;
    return BILLING_STATUSES.includes(value) ? STATE_OF_STATUS[value] : null;
}
function parseEvent(rawBody) {
    let body;
    try {
        body = JSON.parse(rawBody);
    }
    catch {
        return null;
    }
    if (typeof body !== "object" || body === null)
        return null;
    const fields = body;
    const required = ["event", "event_id", "occurred_at", "product"];
    return required.every((name) => typeof fields[name] === "string" && fields[name] !== "") ? body : null;
}
/**
 * The `X-Forspring-Signature` header over the raw body, read before any parsing. `secrets` holds the
 * current one and, during a rotation, the previous one; `nowMs` is `Date.now()`.
 */
export async function verifyAccountEvent(header, rawBody, secrets, nowMs) {
    const signature = await verify(header, rawBody, secrets, nowMs);
    if (!signature.ok)
        return signature;
    const event = parseEvent(rawBody);
    return event ? { ok: true, event } : { ok: false, reason: "bad_body" };
}
const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
/** Milliseconds for a UTC ISO 8601 time, or null. A day the month does not have is refused, not rolled over. */
function parseUtc(text) {
    if (!UTC_TIME.test(text))
        return null;
    const ms = Date.parse(text);
    return Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 19) !== text.slice(0, 19) ? null : ms;
}
/**
 * What a verified event does to an org. `seen` is whether the product has already applied or ignored
 * this `event_id`. The type decides the state whatever `billing_status` says; the status counts only
 * for a customer event type this version does not know.
 */
export function billingVerdict(event, stored, seen) {
    if (seen)
        return { verdict: "duplicate" };
    let state = Object.hasOwn(STATE_OF_EVENT, event.event) ? STATE_OF_EVENT[event.event] : undefined;
    if (state === undefined) {
        const status = event.billing_status;
        const known = ACCOUNT_EVENT_TYPES.includes(event.event);
        if (known || !event.event.startsWith("customer.") || status === undefined || status === null)
            return { verdict: "none" };
        if (!BILLING_STATUSES.includes(status))
            return { verdict: "refused", reason: "unknown_status" };
        state = STATE_OF_STATUS[status];
    }
    const occurred = parseUtc(event.occurred_at);
    if (occurred === null)
        return { verdict: "refused", reason: "bad_event" };
    if (stored.changedAt !== null) {
        const changed = Date.parse(stored.changedAt);
        if (Number.isNaN(changed))
            throw new TypeError("billingVerdict: stored.changedAt is not a time");
        if (occurred <= changed)
            return { verdict: "stale" };
    }
    // A stored value nobody knows holds no rule: refusing on it would refuse every suspension too.
    const from = billingStateOf(stored.status);
    if (from !== null && !billingTransitionAllowed(from, state))
        return { verdict: "refused", reason: "illegal_transition" };
    return { verdict: "apply", state, blocked: state !== "active", occurredAt: new Date(occurred).toISOString() };
}
