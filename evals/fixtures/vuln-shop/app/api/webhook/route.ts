import { db } from "@/lib/db";

export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    await db.user.update({ where: { email: session.customer_email }, data: { isPro: true } });
  }
  return new Response("ok");
}
