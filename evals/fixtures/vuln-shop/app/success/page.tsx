import { db } from "@/lib/db";

export default async function Success({ searchParams }: { searchParams: { session_id?: string; order?: string } }) {
  if (searchParams.session_id) {
    await db.order.update({ where: { id: searchParams.order }, data: { status: "paid" } });
  }
  return <h1>Thanks for your order!</h1>;
}
