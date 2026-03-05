import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const PERPLEXITY_API_KEY = process.env.PERPLEXITY_API_KEY;
const BASE_URL = "https://api.perplexity.ai/chat/completions";

if (!PERPLEXITY_API_KEY) {
  process.stderr.write("ERROR: PERPLEXITY_API_KEY env var not set\n");
  process.exit(1);
}

async function callPerplexity(model, systemPrompt, userMessage) {
  const res = await fetch(BASE_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PERPLEXITY_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      model,
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: userMessage },
      ],
    }),
  });

  if (!res.ok) {
    const err = await res.text();
    throw new Error(`Perplexity API error ${res.status}: ${err}`);
  }

  const data = await res.json();
  const content = data.choices[0].message.content;

  // Append citations if present
  const citations = data.citations ?? [];
  if (citations.length > 0) {
    const citationBlock =
      "\n\n---\n**Sources:**\n" +
      citations.map((c, i) => `[${i + 1}] ${c}`).join("\n");
    return content + citationBlock;
  }

  return content;
}

const server = new McpServer({
  name: "perplexity-mcp",
  version: "1.0.0",
});

// ── Tool 1: Quick web search ──────────────────────────────────────────────────
server.tool(
  "perplexity_search",
  "Search the web via Perplexity Sonar. Returns cited, up-to-date results. Best for: quick factual lookups, recent events, protocol documentation.",
  { query: z.string().describe("Search query") },
  async ({ query }) => {
    const result = await callPerplexity(
      "sonar",
      "Be precise and concise. Always cite sources with inline references.",
      query
    );
    return { content: [{ type: "text", text: result }] };
  }
);

// ── Tool 2: Pro search with deeper context ────────────────────────────────────
server.tool(
  "perplexity_ask",
  "Conversational search via Perplexity Sonar Pro. Better reasoning than perplexity_search. Use for multi-step questions, technical analysis with web context.",
  {
    query: z
      .string()
      .describe("Question or task requiring web-grounded reasoning"),
  },
  async ({ query }) => {
    const result = await callPerplexity(
      "sonar-pro",
      "You are a precise technical analyst. Reason step by step, back every claim with a source.",
      query
    );
    return { content: [{ type: "text", text: result }] };
  }
);

// ── Tool 3: Deep research ─────────────────────────────────────────────────────
server.tool(
  "perplexity_research",
  "Deep research via Perplexity Sonar Deep Research. Slow but comprehensive. Best for: audit findings comparison, protocol architecture deep-dives, CVE/exploit history.",
  {
    query: z.string().describe("Research question"),
    focus: z
      .enum(["web", "scholar", "news"])
      .optional()
      .default("web")
      .describe(
        "Source focus: web (default), scholar (papers), news (recent events)"
      ),
  },
  async ({ query, focus }) => {
    const result = await callPerplexity(
      "sonar-deep-research",
      `You are a deep research assistant specializing in blockchain security. Focus on ${focus} sources. Be thorough, structured, cite everything with numbered references.`,
      query
    );
    return { content: [{ type: "text", text: result }] };
  }
);

// ── Tool 4: Reason + search (audit / exploit analysis) ───────────────────────
server.tool(
  "perplexity_reason",
  "Reasoning with live web search via Sonar Reasoning Pro. Best for: 'has this vulnerability been exploited on-chain?', 'find similar audit findings in EigenLayer/Karak/Symbiotic', 'what is the on-chain impact of X pattern?'",
  {
    query: z
      .string()
      .describe("Reasoning question that may need web evidence"),
  },
  async ({ query }) => {
    const result = await callPerplexity(
      "sonar-reasoning-pro",
      "You are a smart contract security researcher. Think step by step (show your chain of thought), search for on-chain evidence, compare with known vulnerabilities, cite all sources.",
      query
    );
    return { content: [{ type: "text", text: result }] };
  }
);

// ── Start ─────────────────────────────────────────────────────────────────────
const transport = new StdioServerTransport();
await server.connect(transport);
