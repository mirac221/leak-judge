import { anthropic } from "@/lib/ai";
import { getUser } from "@/lib/auth";
import { rateLimit } from "@/lib/limit";

export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return new Response("unauthorized", { status: 401 });
  if (!(await rateLimit(user.id))) return new Response("slow down", { status: 429 });
  const body = await req.json();
  const msg = await anthropic.messages.create({
    model: "claude-sonnet-5-5",
    max_tokens: 1024,
    messages: [{ role: "user", content: String(body.prompt).slice(0, 4000) }],
  });
  return Response.json({ text: msg.content[0].type === "text" ? msg.content[0].text : "" });
}
