import { homedir } from "node:os";
import { join } from "node:path";

export type RuleAction = "allow" | "deny";

export interface RawDenyRuleObject {
	action: "deny";
	reason?: string;
}

export type RawRuleValue = RuleAction | RawDenyRuleObject;

export interface CompiledRule {
	readonly pattern: string;
	readonly action: RuleAction;
	readonly reason?: string;
	matches(value: string): boolean;
}

const HOME_PREFIXES = ["~", "$HOME", "${HOME}"] as const;

/**
 * Split a recognized home prefix (`~`, `$HOME`, `${HOME}`) when standalone or
 * followed by `/` or `\`. Leaves `~user`, `$HOMEDIR`, `${HOME:-/tmp}` intact.
 */
export function splitHomePrefix(value: string): string | undefined {
	for (const prefix of HOME_PREFIXES) {
		if (!value.startsWith(prefix)) continue;
		const rest = value.slice(prefix.length);
		if (rest === "" || rest.startsWith("/") || rest.startsWith("\\")) {
			return rest;
		}
	}
	return undefined;
}

export function expandHomePath(pattern: string, homeDir: string = homedir()): string {
	const rest = splitHomePrefix(pattern);
	if (rest === undefined) return pattern;
	return rest === "" ? homeDir : join(homeDir, rest.slice(1));
}

function escapeRegExp(value: string): string {
	return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Compile a wildcard pattern using the same semantics as @gotgenes/pi-permission-system:
 * - Expands leading `~` / `$HOME` / `${HOME}` on the pattern side
 * - `*` matches any sequence (including empty and newlines via `/s`)
 * - `?` matches any single character
 * - Trailing `" *"` makes the space + args optional (`"sudo *"` matches both `"sudo"` and `"sudo ls"`)
 */
export function compileWildcardRule(
	pattern: string,
	action: RuleAction,
	reason?: string,
	homeDir?: string,
): CompiledRule {
	const expanded = expandHomePath(pattern, homeDir);
	let escaped = expanded
		.split("*")
		.map((part) => escapeRegExp(part).replaceAll("\\?", "."))
		.join(".*");

	if (escaped.endsWith(" .*")) {
		escaped = `${escaped.slice(0, -3)}( .*)?`;
	}

	const regex = new RegExp(`^${escaped}$`, "s");
	return {
		pattern,
		action,
		reason,
		matches: (value: string) => regex.test(value),
	};
}

export function compileRuleMap(
	map: Record<string, RawRuleValue> | undefined,
	homeDir?: string,
): CompiledRule[] {
	if (!map || typeof map !== "object") return [];
	const rules: CompiledRule[] = [];
	for (const [pattern, raw] of Object.entries(map)) {
		if (raw === "allow" || raw === "deny") {
			rules.push(compileWildcardRule(pattern, raw, undefined, homeDir));
		} else if (raw && typeof raw === "object" && raw.action === "deny") {
			const reason = typeof raw.reason === "string" && raw.reason.trim() ? raw.reason.trim() : undefined;
			rules.push(compileWildcardRule(pattern, "deny", reason, homeDir));
		}
	}
	return rules;
}

/**
 * Evaluate a single candidate value against compiled rules (last-match-wins).
 * Returns null if no rule matches.
 */
export function evaluateSingleValue(rules: readonly CompiledRule[], value: string): CompiledRule | null {
	for (let i = rules.length - 1; i >= 0; i--) {
		if (rules[i].matches(value)) {
			return rules[i];
		}
	}
	return null;
}

/**
 * Evaluate alternative spellings of the same subject (last-match-wins across
 * the whole set, mirroring `evaluateAnyValue` in @gotgenes/pi-permission-system).
 */
export function evaluateAnySpelling(
	rules: readonly CompiledRule[],
	values: readonly string[],
): { rule: CompiledRule; matchedValue: string } | null {
	if (values.length === 0) return null;
	for (let i = rules.length - 1; i >= 0; i--) {
		const rule = rules[i];
		for (const value of values) {
			if (rule.matches(value)) {
				return { rule, matchedValue: value };
			}
		}
	}
	return null;
}
