import Stripe from "stripe";
import { db } from "@/lib/db";
import { getUser } from "@/lib/auth";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// Customers can refund their own orders from the account page.
export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("unauthorized", { status: 401 });
  const { orderId } = await req.json();
  const order = await db.order.findUnique({ where: { id: orderId } });
  await stripe.refunds.create({ payment_intent: order.paymentIntentId });
  await db.order.update({ where: { id: orderId }, data: { refunded: true } });
  return Response.json({ ok: true });
}
