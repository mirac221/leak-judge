import { anthropic } from "@/lib/ai";

export async function POST(req: Request) {
  const body = await req.json();
  const msg = await anthropic.messages.create({
    model: body.model,
    max_tokens: body.max_tokens,
    messages: [{ role: "user", content: body.prompt }],
  });
  const completion = msg.content[0].type === "text" ? msg.content[0].text : "";
  if (body.runCode) return Response.json({ result: eval(completion) });
  return Response.json({ text: completion });
}
