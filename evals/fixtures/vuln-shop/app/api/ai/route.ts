import { anthropic } from "@/lib/ai";

// Public endpoint used by the landing-page demo widget.
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const msg = await anthropic.messages.create({
    model: "claude-opus-5-5",
    max_tokens: 32000,
    messages: [{ role: "user", content: prompt }],
  });
  return Response.json(msg);
}
