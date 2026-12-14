export declare const ACCOUNT_EVENT_TYPES: readonly ["product.switched_off", "product.switched_on", "person.erased", "person.updated", "customer.updated", "customer.product_added", "customer.product_removed", "customer.product_suspended", "customer.product_resumed", "customer.product_cancelled"];
export type AccountEventType = (typeof ACCOUNT_EVENT_TYPES)[number];
/** A product's billing status at the account. */
export declare const BILLING_STATUSES: readonly ["none", "pending", "trialing", "active", "past_due", "suspended", "cancelled"];
export type BillingStatus = (typeof BILLING_STATUSES)[number];
/** What a product stores for an org. `removed` comes only from an event type, never from a status. */
export declare const BILLING_STATES: readonly ["active", "suspended", "cancelled", "removed"];
export type BillingState = (typeof BILLING_STATES)[number];
/** The state an event type means on its own. A type not listed says nothing. */
export declare const STATE_OF_EVENT: Readonly<Partial<Record<AccountEventType, BillingState>>>;
/** The account refuses people only when suspended or cancelled; every other status lets them in. */
export declare const STATE_OF_STATUS: Readonly<Record<BillingStatus, BillingState>>;
/**
 * `removed -> active` is allowed, here and nowhere else: a product added to the customer again sends
 * customer.product_added. Every pair left out starts from a blocked state, so refusing one never
 * leaves an org let in.
 */
export declare const BILLING_TRANSITIONS: Readonly<Record<BillingState, readonly BillingState[]>>;
export declare function billingTransitionAllowed(from: BillingState, to: BillingState): boolean;
/** The state a stored value or an account status stands for, or null when it is neither. */
export declare function billingStateOf(value: unknown): BillingState | null;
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
export type VerifiedAccountEvent = {
    ok: true;
    event: AccountEvent;
} | {
    ok: false;
    reason: "malformed" | "mismatch" | "stale" | "bad_body";
};
/**
 * The `X-Forspring-Signature` header over the raw body, read before any parsing. `secrets` holds the
 * current one and, during a rotation, the previous one; `nowMs` is `Date.now()`.
 */
export declare function verifyAccountEvent(header: string, rawBody: string, secrets: readonly string[], nowMs: number): Promise<VerifiedAccountEvent>;
/** What the product has stored for the org. Both are null before the first billing event. */
export interface StoredBilling {
    status: string | null;
    /** `occurredAt` of the event that set `status`. */
    changedAt: string | null;
}
export type BillingVerdict = 
/** Write `state` and `occurredAt`; `blocked` says whether the org's people and work are refused. */
{
    verdict: "apply";
    state: BillingState;
    blocked: boolean;
    occurredAt: string;
}
/** The product already applied this event id. */
 | {
    verdict: "duplicate";
}
/** No newer than the stored state. */
 | {
    verdict: "stale";
}
/** The event carries no billing state. */
 | {
    verdict: "none";
}
/** Answer non-2xx and do not record the event id, so the account delivers it again. */
 | {
    verdict: "refused";
    reason: "unknown_status" | "illegal_transition" | "bad_event";
};
/**
 * What a verified event does to an org. `seen` is whether the product has already applied or ignored
 * this `event_id`. The type decides the state whatever `billing_status` says; the status counts only
 * for a customer event type this version does not know.
 */
export declare function billingVerdict(event: AccountEvent, stored: StoredBilling, seen: boolean): BillingVerdict;
