/**
 * Guardrails do harness CTI para o pi.
 * - Toda chamada MCP passa por scripts/guard.py (política em scripts/policy.json).
 * - Leitura de .env bloqueada.
 * - Casos abertos (scripts/cases.py status) entram no system prompt.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

export default function (pi: ExtensionAPI) {
	let casos = "";

	pi.on("session_start", async (_event, ctx) => {
		const r = await pi.exec("python3", ["scripts/cases.py", "status"], { cwd: ctx.cwd, timeout: 10000 }).catch(() => undefined);
		casos = r?.stdout?.trim() ?? "";
	});

	pi.on("before_agent_start", async (event) => {
		if (!casos) return undefined;
		return { systemPrompt: `${event.systemPrompt}\n\n# Estado dos casos (scripts/cases.py status)\n${casos}\n` };
	});

	pi.on("tool_call", async (event, ctx) => {
		const name = event.toolName;
		const input = (event.input ?? {}) as Record<string, unknown>;

		if (name === "read" || name === "edit" || name === "write") {
			const path = String(input.path ?? input.file_path ?? "");
			if (/(^|\/)\.env(\.[^/]*)?$/.test(path) && !path.endsWith(".env.example")) {
				return { block: true, reason: "Leitura/escrita de .env bloqueada pelo harness (AGENTS.md: Segredos)" };
			}
			return undefined;
		}
		if (!name.startsWith("mcp__")) return undefined;

		const r = await pi.exec("python3", ["scripts/guard.py", "--format", "pi", JSON.stringify({ tool: name, input })], {
			cwd: ctx.cwd,
			timeout: 10000,
		});
		let verdict = { decision: "ask", reason: `guard.py falhou (exit ${r.code}): ${r.stderr.trim()}; a política não foi avaliada, confirme` };
		try {
			verdict = JSON.parse(r.stdout);
		} catch {}

		if (verdict.decision === "deny") return { block: true, reason: verdict.reason };
		if (verdict.decision === "ask") {
			if (!ctx.hasUI) return { block: true, reason: `${verdict.reason} (sem UI para confirmar)` };
			const choice = await ctx.ui.select(`${verdict.reason}\n\n${name}\n${JSON.stringify(input, null, 2)}\n\nPermitir?`, ["Sim", "Não"]);
			if (choice !== "Sim") return { block: true, reason: "Recusado pelo analista" };
		}
		return undefined;
	});
}
