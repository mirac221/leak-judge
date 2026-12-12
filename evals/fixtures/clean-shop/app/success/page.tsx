import Stripe from "stripe";
import { db } from "@/lib/db";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export default async function Success({ searchParams }: { searchParams: { session_id?: string } }) {
  const session = searchParams.session_id ? await stripe.checkout.sessions.retrieve(searchParams.session_id) : null;
  const paid = session?.payment_status === "paid";
  return <h1>{paid ? "Thanks, payment received!" : "We are confirming your payment…"}</h1>;
}
