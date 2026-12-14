/**
 * One delivery as the account signs it: `header` is what the account's signer
 * (src/events/signing.ts, `signatureHeader`) gives for `secret`, `body` and `t` (unix seconds).
 */
export const SIGNATURE_VECTOR = {
    secret: "fswh_invented_vector_secret_for_tests_only_000",
    t: 1795000000,
    body: '{"event":"customer.product_suspended","event_id":"00000000-0000-4000-8000-000000000001","occurred_at":"2026-11-18T11:06:40.000Z","product":"exampleproduct","customer_id":"acme","product_org_id":"acme","billing_status":"suspended","name":"Acme Søndergård"}',
    header: "t=1795000000,v1=889f6bd8888b6b82a0d48097c95862a99798a30dfd607902003bb256a0f2aa00",
};
/**
 * Sign each `event` under the product's test secret, post the deliveries of one case to the receiver
 * in order, and after each check the answer and the stored status. Seed a fresh org for every case,
 * and forget the event ids between cases.
 */
export function conformanceCases(options) {
    const { product, orgId } = options;
    const at = (minute) => new Date(Date.UTC(2026, 10, 18, 11, minute)).toISOString();
    let id = 0;
    const event = (type, minute, fields = {}) => ({
        event: type,
        event_id: `conformance-${++id}`,
        occurred_at: at(minute),
        product,
        customer_id: orgId,
        product_org_id: orgId,
        ...fields,
    });
    const billing = (type, minute, billing_status) => event(`customer.product_${type}`, minute, billing_status === undefined ? {} : { billing_status });
    const takes = (delivered, status) => ({ event: delivered, accepted: true, status });
    const refuses = (delivered, status) => ({ event: delivered, accepted: false, status });
    const from = (status) => ({ status, changedAt: null });
    const suspension = billing("suspended", 2, "suspended");
    const redelivered = takes(billing("suspended", 1, "suspended"), "suspended");
    const early = billing("cancelled", 3, "cancelled");
    const readded = billing("added", 2);
    return [
        { name: "a suspension blocks", start: from("active"), deliveries: [takes(billing("suspended", 1, "suspended"), "suspended")] },
        ...["active", "trialing", "past_due", "pending", "none"].map((status) => ({
            name: `a resume carrying ${status} lifts the block`,
            start: from("suspended"),
            deliveries: [takes(billing("resumed", 1, status), "active")],
        })),
        {
            name: "a resume older than the suspension changes nothing",
            start: from("active"),
            deliveries: [takes(suspension, "suspended"), takes(billing("resumed", 1, "active"), "suspended")],
        },
        {
            name: "a suspension delivered twice is taken both times",
            start: from("active"),
            deliveries: [redelivered, redelivered],
        },
        {
            name: "a suspension with a status the account does not have still blocks",
            start: from("active"),
            deliveries: [takes(billing("suspended", 1, "frozen"), "suspended")],
        },
        {
            name: "a removed org comes back when it is added again",
            start: from("active"),
            deliveries: [takes(billing("removed", 1), "removed"), takes(billing("added", 2), "active")],
        },
        {
            name: "a cancelled org is not suspended",
            start: from("cancelled"),
            deliveries: [refuses(billing("suspended", 1, "suspended"), "cancelled")],
        },
        {
            name: "an event that arrives before the one it follows is taken when delivered again",
            start: from("removed"),
            deliveries: [refuses(early, "removed"), takes(readded, "active"), takes(early, "cancelled")],
        },
        {
            name: "another product's event changes nothing",
            start: from("active"),
            deliveries: [takes(event("customer.product_suspended", 1, { product: `${product}-other`, billing_status: "suspended" }), "active")],
        },
        {
            name: "a person switched off leaves billing alone",
            start: from("suspended"),
            deliveries: [takes(event("product.switched_off", 1, { sub: "acct_invented_1" }), "suspended")],
        },
    ];
}
