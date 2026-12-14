import type { AccountEvent, BillingState } from "./account-events.js";
/**
 * One delivery as the account signs it: `header` is what the account's signer
 * (src/events/signing.ts, `signatureHeader`) gives for `secret`, `body` and `t` (unix seconds).
 */
export declare const SIGNATURE_VECTOR: {
    readonly secret: "fswh_invented_vector_secret_for_tests_only_000";
    readonly t: 1795000000;
    readonly body: '{"event":"customer.product_suspended","event_id":"00000000-0000-4000-8000-000000000001","occurred_at":"2026-11-18T11:06:40.000Z","product":"exampleproduct","customer_id":"acme","product_org_id":"acme","billing_status":"suspended","name":"Acme Søndergård"}';
    readonly header: "t=1795000000,v1=889f6bd8888b6b82a0d48097c95862a99798a30dfd607902003bb256a0f2aa00";
};
export interface ConformanceDelivery {
    event: AccountEvent;
    /** Whether the receiver answers 2xx. When false the account delivers the event again later. */
    accepted: boolean;
    /** The org's stored billing status after this delivery. */
    status: BillingState;
}
export interface ConformanceCase {
    name: string;
    /** Seed the org with this before the first delivery. */
    start: {
        status: BillingState;
        changedAt: string | null;
    };
    deliveries: ConformanceDelivery[];
}
/**
 * Sign each `event` under the product's test secret, post the deliveries of one case to the receiver
 * in order, and after each check the answer and the stored status. Seed a fresh org for every case,
 * and forget the event ids between cases.
 */
export declare function conformanceCases(options: {
    product: string;
    orgId: string;
}): ConformanceCase[];
