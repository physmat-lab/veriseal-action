// Minimal billing calculation example for VeriSeal Proof-of-Kill self-verification
export function computeNetPayoutCents(grossCents, feeBps, isRefunded) {
  if (isRefunded || grossCents <= 0) return 0;
  const fee = Math.trunc((grossCents * feeBps) / 10000);
  if (fee >= grossCents) return 0;
  return grossCents - fee;
}
