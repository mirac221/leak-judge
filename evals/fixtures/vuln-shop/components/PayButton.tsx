"use client";
import { useStripe, useElements } from "@stripe/react-stripe-js";

export function PayButton() {
  const stripe = useStripe();
  const elements = useElements();
  async function pay() {
    await stripe.confirmPayment({ elements, confirmParams: { return_url: window.location.origin + "/success" } });
  }
  return <button onClick={pay}>Pay</button>;
}
