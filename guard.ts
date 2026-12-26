import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeBashCommand } from "./bash-analyzer.ts";
import { evaluatePathRules, extractToolInputPath, resolveAccessPath } from "./path-utils.ts";
import {
	type CompiledRule,
	compileRuleMap,
	evaluateAnySpelling,
	type RawRuleValue,
} from "./wildcard.ts";

export interface RawBlacklistConfig {
	enabled?: boolean;
	path?: Record<string, RawRuleValue>;
	bash?: Record<string, RawRuleValue>;
}

export interface CompiledBlacklistConfig {
	readonly enabled: boolean;
	readonly pathRules: readonly CompiledRule[];
	readonly bashRules: readonly CompiledRule[];
	readonly sourcePath: string;
}

export interface GuardDecision {
	readonly blocked: boolean;
	readonly surface?: "path" | "bash";
	readonly matchedPattern?: string;
	readonly reason?: string;
}

const PACKAGE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const EXAMPLE_CONFIG_PATH = path.join(PACKAGE_DIR, "config.example.json");

export function compileBlacklistConfig(
	raw: RawBlacklistConfig,
	sourcePath = "<memory>",
	homeDir?: string,
): CompiledBlacklistConfig {
	return {
		enabled: raw.enabled !== false,
		pathRules: compileRuleMap(raw.path, homeDir),
		bashRules: compileRuleMap(raw.bash, homeDir),
		sourcePath,
	};
}

export function ensureConfigFile(configPath: string, templatePath: string = EXAMPLE_CONFIG_PATH): void {
	if (existsSync(configPath)) return;
	mkdirSync(path.dirname(configPath), { recursive: true });
	const fallback = existsSync(templatePath)
		? readFileSync(templatePath, "utf8")
		: `${JSON.stringify({ enabled: true, path: { "*": "allow" }, bash: { "*": "allow" } }, null, 2)}\n`;
	try {
		writeFileSync(configPath, fallback, { encoding: "utf8", flag: "wx" });
	} catch (error) {
		if (!existsSync(configPath)) throw error;
	}
}

export class ConfigLoader {
	private cached: CompiledBlacklistConfig | null = null;
	private cachedMtimeMs = -1;
	private lastError: string | null = null;
	private readonly configPath: string;
	private readonly homeDir: string;
	private readonly autoSeed: boolean;

	constructor(
		configPath: string = EXAMPLE_CONFIG_PATH,
		options?: { homeDir?: string; autoSeed?: boolean },
	) {
		this.configPath = configPath;
		this.homeDir = options?.homeDir ?? homedir();
		this.autoSeed = options?.autoSeed ?? false;
	}

	getConfigPath(): string {
		return this.configPath;
	}

	getLastError(): string | null {
		return this.lastError;
	}

	load(force = false): CompiledBlacklistConfig {
		try {
			if (this.autoSeed) {
				ensureConfigFile(this.configPath);
			}
			const stat = statSync(this.configPath);
			if (!force && this.cached && stat.mtimeMs === this.cachedMtimeMs) {
				return this.cached;
			}
			const text = readFileSync(this.configPath, "utf8");
			const parsed = JSON.parse(text) as RawBlacklistConfig;
			const compiled = compileBlacklistConfig(parsed, this.configPath, this.homeDir);
			this.cached = compiled;
			this.cachedMtimeMs = stat.mtimeMs;
			this.lastError = null;
			return compiled;
		} catch (error) {
			this.lastError = error instanceof Error ? error.message : String(error);
			if (this.cached) {
				return this.cached;
			}
			return compileBlacklistConfig({ enabled: true, path: {}, bash: {} }, this.configPath, this.homeDir);
		}
	}
}

function formatDenyReason(
	surface: "path" | "bash",
	pattern: string,
	target: string,
	customReason?: string,
	extra?: string,
): string {
	const header = `[pi-blacklist-guard] Blocked ${surface} rule "${pattern}" for ${target}${extra ? ` (${extra})` : ""}`;
	return customReason ? `${header}: ${customReason}` : header;
}

export function evaluateToolCall(
	toolName: string,
	input: unknown,
	config: CompiledBlacklistConfig,
	options: { cwd: string; homeDir?: string },
): GuardDecision {
	if (!config.enabled) {
		return { blocked: false };
	}

	const cwd = options.cwd || process.cwd();
	const homeDir = options.homeDir ?? homedir();

	if (toolName === "bash") {
		const command =
			input && typeof input === "object" && typeof (input as Record<string, unknown>).command === "string"
				? ((input as Record<string, unknown>).command as string)
				: "";
		if (!command.trim()) {
			return { blocked: false };
		}

		const analysis = analyzeBashCommand(command, cwd, homeDir);

		// 1. Check bash command rules across every command unit (including chained, substituted, unwrapped)
		if (config.bashRules.length > 0) {
			for (const cmd of analysis.commands) {
				const match = evaluateAnySpelling(config.bashRules, cmd.spellings);
				if (match?.rule.action === "deny") {
					return {
						blocked: true,
						surface: "bash",
						matchedPattern: match.rule.pattern,
						reason: formatDenyReason("bash", match.rule.pattern, `"${match.matchedValue}"`, match.rule.reason),
					};
				}
			}
		}

		// 2. Check cross-cutting path rules across extracted bash path tokens & redirections
		if (config.pathRules.length > 0) {
			for (const candidate of analysis.paths) {
				const deny = evaluatePathRules(config.pathRules, candidate.resolved);
				if (deny) {
					const extra = deny.resolvedViaSymlink ? `resolved symlink -> ${deny.matchedPath}` : undefined;
					return {
						blocked: true,
						surface: "path",
						matchedPattern: deny.pattern,
						reason: formatDenyReason("path", deny.pattern, `"${candidate.rawToken}"`, deny.reason, extra),
					};
				}
			}
		}

		return { blocked: false };
	}

	// Non-bash tools: check cross-cutting path rules
	if (config.pathRules.length > 0) {
		const extracted = extractToolInputPath(toolName, input);
		if (extracted) {
			const resolved = resolveAccessPath(extracted.path, {
				cwd,
				isBuiltinTool: extracted.isBuiltinTool,
				homeDir,
			});
			if (resolved) {
				const deny = evaluatePathRules(config.pathRules, resolved);
				if (deny) {
					const extra = deny.resolvedViaSymlink ? `resolved symlink -> ${deny.matchedPath}` : undefined;
					return {
						blocked: true,
						surface: "path",
						matchedPattern: deny.pattern,
						reason: formatDenyReason("path", deny.pattern, `"${extracted.path}"`, deny.reason, extra),
					};
				}
			}
		}
	}

	return { blocked: false };
}
