import { existsSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { type CompiledRule, evaluateAnySpelling, expandHomePath } from "./wildcard.ts";

const BUILTIN_PATH_TOOLS = new Set(["read", "write", "edit", "ls", "find", "grep"]);
const UNICODE_SPACES = /[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g;

export interface ResolvedAccessPath {
	readonly lexical: string;
	readonly lexicalAliases: readonly string[];
	readonly canonical: string;
}

/**
 * Resolve an absolute path to its canonical (symlink-resolved) form by walking
 * ancestors up to `/` and re-appending the non-existent tail.
 * Mirrors `@gotgenes/pi-permission-system/src/path/canonicalize-path.ts`.
 */
export function canonicalizePath(absolutePath: string): string {
	if (!absolutePath) return absolutePath;
	const root = path.parse(absolutePath).root;
	const rest = absolutePath.slice(root.length);
	const parts = rest.split(path.sep).filter(Boolean);

	for (let i = parts.length; i >= 0; i--) {
		const candidate = root + parts.slice(0, i).join(path.sep);
		try {
			const real = realpathSync(candidate);
			const tail = parts.slice(i);
			return tail.length === 0 ? real : path.join(real, ...tail);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code !== "ENOENT" && code !== "ENOTDIR") {
				return absolutePath;
			}
		}
	}
	return absolutePath;
}

/**
 * Normalize a Pi built-in file tool path in Pi's order:
 * Unicode spaces -> strip leading `@` -> `~` expansion -> `file://` URL -> resolve against cwd.
 */
function normalizeBuiltinToolPath(rawPath: string, cwd: string, homeDir: string): {
	lexical: string;
	relativeSpelling?: string;
} {
	const spaced = rawPath.replace(UNICODE_SPACES, " ");
	const unprefixed = spaced.startsWith("@") ? spaced.slice(1) : spaced;

	let expanded = unprefixed;
	if (expanded === "~") {
		expanded = homeDir;
	} else if (expanded.startsWith("~/")) {
		expanded = path.join(homeDir, expanded.slice(2));
	} else if (expanded.startsWith("file://")) {
		try {
			expanded = fileURLToPath(expanded);
		} catch {
			// Leave malformed file:// URL as typed
		}
	}

	const lexical = path.resolve(cwd, expanded);
	const relativeSpelling = !path.isAbsolute(expanded) ? expanded : undefined;
	return { lexical, relativeSpelling };
}

function cwdRelativeAlias(absolutePath: string, cwd: string): string | undefined {
	const rel = path.relative(cwd, absolutePath);
	if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
		return undefined;
	}
	return rel;
}

/**
 * Build lexical aliases and canonical path for a tool input path or bash token.
 */
export function resolveAccessPath(
	rawPath: string,
	options: {
		cwd: string;
		resolveBase?: string;
		isBuiltinTool?: boolean;
		homeDir?: string;
	},
): ResolvedAccessPath | null {
	const trimmed = rawPath.trim();
	if (!trimmed) return null;

	const cwd = options.cwd;
	const resolveBase = options.resolveBase ?? cwd;
	const homeDir = options.homeDir ?? homedir();

	let lexical: string;
	let relativeSpelling: string | undefined;

	if (options.isBuiltinTool) {
		const native = normalizeBuiltinToolPath(rawPath, resolveBase, homeDir);
		lexical = native.lexical;
		relativeSpelling = native.relativeSpelling;
	} else {
		const homeExpanded = expandHomePath(trimmed, homeDir);
		lexical = path.resolve(resolveBase, homeExpanded);
		if (!path.isAbsolute(homeExpanded)) {
			relativeSpelling = homeExpanded;
		}
	}

	const aliases = new Set<string>([lexical]);
	const relToCwd = cwdRelativeAlias(lexical, cwd);
	if (relToCwd) aliases.add(relToCwd);
	if (relativeSpelling) aliases.add(relativeSpelling);

	const canonical = canonicalizePath(lexical);
	return {
		lexical,
		lexicalAliases: [...aliases],
		canonical,
	};
}

/**
 * Extract a path from any tool call (built-in file tools, MCP proxy, extension tools).
 * Returns null for bash (handled by the bash analyzer) or tools without a path field.
 */
export function extractToolInputPath(
	toolName: string,
	input: unknown,
): { path: string; isBuiltinTool: boolean } | null {
	if (toolName === "bash") return null;
	if (!input || typeof input !== "object") return null;
	const rec = input as Record<string, unknown>;

	if (BUILTIN_PATH_TOOLS.has(toolName)) {
		return typeof rec.path === "string" && rec.path.trim()
			? { path: rec.path, isBuiltinTool: true }
			: null;
	}

	if (toolName === "mcp" && rec.arguments && typeof rec.arguments === "object") {
		const args = rec.arguments as Record<string, unknown>;
		if (typeof args.path === "string" && args.path.trim()) {
			return { path: args.path, isBuiltinTool: false };
		}
	}

	if (typeof rec.path === "string" && rec.path.trim()) {
		return { path: rec.path, isBuiltinTool: false };
	}

	return null;
}

export interface PathDenyMatch {
	readonly pattern: string;
	readonly reason?: string;
	readonly matchedPath: string;
	readonly resolvedViaSymlink: boolean;
}

/**
 * Evaluate a resolved path against compiled `path` rules.
 *
 * Evaluates lexical spellings with last-match-wins AND canonical (symlink-resolved)
 * spelling with last-match-wins independently; if EITHER resolves to `deny`,
 * the path is denied.
 *
 * This ensures:
 * - `*.env.example` (allow) overrides `*.env.*` (deny) for a real `.env.example`
 * - A symlink `safe.txt -> .env` or `fake.env.example -> .env` is STILL denied
 *   because its canonical target resolves to `deny`.
 */
export function evaluatePathRules(
	rules: readonly CompiledRule[],
	resolved: ResolvedAccessPath,
): PathDenyMatch | null {
	if (rules.length === 0) return null;

	const lexicalMatch = evaluateAnySpelling(rules, resolved.lexicalAliases);
	if (lexicalMatch?.rule.action === "deny") {
		return {
			pattern: lexicalMatch.rule.pattern,
			reason: lexicalMatch.rule.reason,
			matchedPath: lexicalMatch.matchedValue,
			resolvedViaSymlink: false,
		};
	}

	if (resolved.canonical && resolved.canonical !== resolved.lexical) {
		const canonicalMatch = evaluateAnySpelling(rules, [resolved.canonical]);
		if (canonicalMatch?.rule.action === "deny") {
			return {
				pattern: canonicalMatch.rule.pattern,
				reason: canonicalMatch.rule.reason,
				matchedPath: resolved.canonical,
				resolvedViaSymlink: true,
			};
		}
	}

	return null;
}

export function pathExists(absolutePath: string): boolean {
	try {
		return existsSync(absolutePath);
	} catch {
		return false;
	}
}
