import Anthropic from "@anthropic-ai/sdk";
export const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
console.log("anthropic key set:", Boolean(process.env.ANTHROPIC_API_KEY));
