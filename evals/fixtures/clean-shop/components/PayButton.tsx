"use client";
import { useState } from "react";
import { loadStripe } from "@stripe/stripe-js";
import { useStripe, useElements } from "@stripe/react-stripe-js";
export const stripePromise = loadStripe(process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY!);

export function PayButton() {
  const stripe = useStripe();
  const elements = useElements();
  const [err, setErr] = useState("");
  async function pay() {
    const { error } = await stripe!.confirmPayment({ elements: elements!, confirmParams: { return_url: window.location.origin + "/success" } });
    if (error) setErr(error.message ?? "Payment failed");
  }
  return <><button onClick={pay}>Pay</button>{err && <p role="alert">{err}</p>}</>;
}
