import Stripe from "stripe";
import { db } from "@/lib/db";
import { getUser } from "@/lib/auth";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("unauthorized", { status: 401 });
  const { orderId } = await req.json();
  const order = await db.order.findFirst({ where: { id: orderId, userId: user.id, status: "paid", refunded: false } });
  if (!order) return new Response("not found", { status: 404 });
  await stripe.refunds.create({ payment_intent: order.paymentIntentId }, { idempotencyKey: `refund-${order.id}` });
  await db.order.update({ where: { id: order.id }, data: { refunded: true } });
  return Response.json({ ok: true });
}
