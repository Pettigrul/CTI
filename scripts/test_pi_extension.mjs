// Teste da extensão .pi/extensions/cti-guardrails.ts com um ExtensionAPI falso.
// Uso: node scripts/test_pi_extension.mjs   (precisa do pi instalado: usa o jiti dele)
import { execFileSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { realpathSync } from "node:fs";

const root = resolve(dirname(new URL(import.meta.url).pathname), "..");
const piBin = realpathSync(execFileSync("sh", ["-c", "command -v pi"]).toString().trim());
const piPkg = resolve(dirname(piBin), "../..")  // dist/bundle/cli.js -> pacote;
const { createJiti } = createRequire(join(piPkg, "package.json"))("jiti");
const ext = (await createJiti(import.meta.url).import(join(root, ".pi/extensions/cti-guardrails.ts"))).default;

const handlers = {};
const fakePi = {
  on: (ev, fn) => (handlers[ev] = fn),
  exec: async (cmd, args, opts) => {
    const r = spawnSync(cmd, args, { cwd: opts?.cwd, encoding: "utf8" });
    return { stdout: r.stdout, stderr: r.stderr, code: r.status ?? 1, killed: false };
  },
};
ext(fakePi);
const ctx = (answer) => ({ cwd: root, hasUI: answer !== undefined, ui: { select: async () => answer } });

const cases = [
  ["destrutiva negada", { toolName: "mcp__misp__delete_event", input: {} }, "Sim", true],
  ["urlscan público confirmado", { toolName: "mcp__cti_extra__urlscan_submit", input: { url: "x", visibility: "public" } }, "Sim", false],
  ["urlscan público recusado", { toolName: "mcp__cti_extra__urlscan_submit", input: { url: "x", visibility: "public" } }, "Não", true],
  ["urlscan privado aprovado", { toolName: "mcp__cti_extra__urlscan_submit", input: { url: "x", visibility: "private" } }, "Sim", false],
  ["urlscan privado recusado", { toolName: "mcp__cti_extra__urlscan_submit", input: { url: "x" } }, "Não", true],
  ["escrita MISP sem UI", { toolName: "mcp__misp__create_event", input: {} }, undefined, true],
  ["leitura MISP livre", { toolName: "mcp__misp__search_by_tags", input: {} }, undefined, false],
  ["leitura de .env negada", { toolName: "read", input: { path: ".env" } }, undefined, true],
  [".env.example liberado", { toolName: "read", input: { path: ".env.example" } }, undefined, false],
  ["bash não interceptado", { toolName: "bash", input: { command: "ls" } }, undefined, false],
];
let fails = 0;
for (const [label, event, answer, expectBlock] of cases) {
  const out = await handlers.tool_call(event, ctx(answer));
  const blocked = Boolean(out?.block);
  if (blocked !== expectBlock) fails++;
  console.log(`${blocked === expectBlock ? "ok  " : "FAIL"} ${label}${out?.reason ? ` — ${out.reason}` : ""}`);
}
await handlers.session_start({}, ctx());
const sp = await handlers.before_agent_start({ systemPrompt: "BASE" });
const injected = sp?.systemPrompt?.includes("scripts/cases.py status");
if (!injected) fails++;
console.log(`${injected ? "ok  " : "FAIL"} status dos casos injetado no system prompt`);
process.exit(fails ? 1 : 0);
