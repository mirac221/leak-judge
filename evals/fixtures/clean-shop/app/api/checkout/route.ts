import Stripe from "stripe";
import { db } from "@/lib/db";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const body = await req.json();
  const product = await db.product.findUnique({ where: { id: body.productId } });
  if (!product) return new Response("not found", { status: 404 });
  const quantity = Math.max(1, Math.min(10, Number(body.quantity) || 1));
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price: product.stripePriceId, quantity }],
    success_url: `${process.env.APP_URL}/success?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${process.env.APP_URL}/cart`,
  });
  return Response.json({ url: session.url });
}
