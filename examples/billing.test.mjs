import test from "node:test";
import assert from "node:assert/strict";
import { computeNetPayoutCents } from "./billing.mjs";

test("computeNetPayoutCents enforces refund fail-closed, bounds & exact fee math", () => {
  assert.equal(computeNetPayoutCents(20000, 500, false), 19000);
  assert.equal(computeNetPayoutCents(10000, 250, false), 9750);
  assert.equal(computeNetPayoutCents(20000, 500, true), 0);
  assert.equal(computeNetPayoutCents(0, 500, false), 0);
  assert.equal(computeNetPayoutCents(-100, 500, false), 0);
  assert.equal(computeNetPayoutCents(100, 10000, false), 0);
  assert.equal(computeNetPayoutCents(100, 15000, false), 0);
});
