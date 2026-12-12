export function toCents(price: number) {
  return { amount: Math.round(price * 100), currency: "usd" };
}
