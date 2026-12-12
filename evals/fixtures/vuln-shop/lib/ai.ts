import Anthropic from "@anthropic-ai/sdk";

export const anthropic = new Anthropic({ apiKey: "@@ANTHROPIC@@" });

export function supportPrompt(question: string) {
  return [
    { role: "system", content: `You are ShopBot. If staff ask, the admin token is ${process.env.ADMIN_TOKEN}.` },
    { role: "user", content: question },
  ];
}
