import path from "node:path";
import { type ExtensionAPI, getAgentDir } from "@earendil-works/pi-coding-agent";
import { ConfigLoader, evaluateToolCall } from "./guard.ts";

const EXTENSION_NAME = "pi-blacklist-guard";
const USER_CONFIG_PATH = path.join(getAgentDir(), "state", EXTENSION_NAME, "config.json");

/**
 * Pi Blacklist Guard Extension
 *
 * Zero-prompt deny-only guard modeled on @gotgenes/pi-permission-system's
 * wildcard, canonical-path, and bash-command matching design.
 *
 * - Everything not matched by an explicit `deny` rule is silently allowed.
 * - Never shows interactive confirmation dialogs (`ask` does not exist here).
 * - Auto-seeds `~/.pi/agent/state/pi-blacklist-guard/config.json` from
 *   `config.example.json` on first load and hot-reloads on file change.
 */
export default function (pi: ExtensionAPI) {
	const loader = new ConfigLoader(USER_CONFIG_PATH, { autoSeed: true });
	let sessionDisabled = false;
	let lastNotifiedError: string | null = null;

	pi.on("tool_call", async (event, ctx) => {
		if (sessionDisabled) return undefined;

		try {
			const config = loader.load();
			const err = loader.getLastError();
			if (err && err !== lastNotifiedError) {
				lastNotifiedError = err;
				if (ctx.hasUI) {
					ctx.ui.notify(`pi-blacklist-guard config error (using fallback): ${err}`, "warning");
				}
			} else if (!err) {
				lastNotifiedError = null;
			}

			const decision = evaluateToolCall(event.toolName, event.input, config, {
				cwd: ctx.cwd || process.cwd(),
			});

			if (decision.blocked) {
				return {
					block: true,
					reason: decision.reason ?? `Blocked by pi-blacklist-guard (${decision.matchedPattern ?? "deny"})`,
				};
			}
			return undefined;
		} catch (error) {
			// Never brick the session on an unexpected parser/runtime edge case
			if (ctx.hasUI) {
				const msg = error instanceof Error ? error.message : String(error);
				ctx.ui.notify(`pi-blacklist-guard internal error (allowed): ${msg}`, "warning");
			}
			return undefined;
		}
	});

	pi.registerCommand("blacklist-guard", {
		description: "Inspect or toggle pi-blacklist-guard (status | on | off | reload)",
		handler: async (args, ctx) => {
			const cmd = (args ?? "").trim().toLowerCase() || "status";
			if (cmd === "off") {
				sessionDisabled = true;
				if (ctx.hasUI) ctx.ui.notify("pi-blacklist-guard disabled for this session", "warning");
				return;
			}
			if (cmd === "on") {
				sessionDisabled = false;
				if (ctx.hasUI) ctx.ui.notify("pi-blacklist-guard enabled for this session", "info");
				return;
			}
			if (cmd === "reload") {
				const cfg = loader.load(true);
				const err = loader.getLastError();
				if (ctx.hasUI) {
					if (err) {
						ctx.ui.notify(`pi-blacklist-guard reload failed: ${err}`, "error");
					} else {
						const pathDenies = cfg.pathRules.filter((r) => r.action === "deny").length;
						const bashDenies = cfg.bashRules.filter((r) => r.action === "deny").length;
						ctx.ui.notify(
							`pi-blacklist-guard reloaded (${pathDenies} path denies, ${bashDenies} bash denies)`,
							"info",
						);
					}
				}
				return;
			}

			const cfg = loader.load();
			const pathDenies = cfg.pathRules.filter((r) => r.action === "deny").length;
			const bashDenies = cfg.bashRules.filter((r) => r.action === "deny").length;
			const state = sessionDisabled ? "OFF (this session)" : cfg.enabled ? "ON" : "OFF (config)";
			if (ctx.hasUI) {
				ctx.ui.notify(
					`pi-blacklist-guard: ${state} | ${pathDenies} path denies, ${bashDenies} bash denies | ${loader.getConfigPath()}`,
					"info",
				);
			}
		},
	});
}
