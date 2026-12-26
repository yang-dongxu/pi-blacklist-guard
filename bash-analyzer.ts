import { homedir } from "node:os";
import path from "node:path";
import { pathExists, resolveAccessPath, type ResolvedAccessPath } from "./path-utils.ts";
import { expandHomePath, splitHomePrefix } from "./wildcard.ts";

export interface ExtractedCommand {
	/** Normalized argv words (quotes stripped). */
	readonly argv: readonly string[];
	/** Candidate command strings to match against `bash` rules (primary + basename fallback). */
	readonly spellings: readonly string[];
	/** Effective working directory tracked via preceding literal `cd` commands. */
	readonly effectiveCwd: string;
}

export interface ExtractedPathCandidate {
	readonly rawToken: string;
	readonly resolved: ResolvedAccessPath;
}

export interface BashAnalysisResult {
	readonly commands: readonly ExtractedCommand[];
	readonly paths: readonly ExtractedPathCandidate[];
}

type Token =
	| { kind: "word"; value: string; hadQuotes: boolean }
	| { kind: "sep"; value: string }
	| { kind: "redir"; value: string };

interface LexResult {
	tokens: Token[];
	nestedScripts: string[];
}

const SHELL_NAMES = new Set(["bash", "sh", "dash", "zsh", "ksh"]);
const LEADING_KEYWORDS = new Set(["if", "then", "elif", "else", "do", "!", "coproc"]);
const IGNORED_KEYWORDS = new Set(["fi", "done", "esac", ";;", ";&", ";;&"]);
const PURE_PRINT_COMMANDS = new Set(["echo", "printf", "true", "false"]);

interface PatternCommandRule {
	/** Flags whose next argument is an inline pattern/script (skipped as path). */
	scriptFlags?: ReadonlySet<string>;
	/** Flags whose next argument is a script file (suppresses positional pattern skipping). */
	scriptFileFlags?: ReadonlySet<string>;
	/** Other flags that take non-path value arguments (map of flag -> arg count). */
	valueFlags?: ReadonlyMap<string, number>;
	/** Leading positional count that is a pattern/script when no scriptFlag/scriptFileFlag was seen. */
	patternPositionals: number;
}

const GREP_RULE: PatternCommandRule = {
	scriptFlags: new Set(["-e", "--regexp"]),
	scriptFileFlags: new Set(["-f", "--file"]),
	valueFlags: new Map([
		["-m", 1], ["--max-count", 1],
		["-A", 1], ["-B", 1], ["-C", 1],
		["--after-context", 1], ["--before-context", 1], ["--context", 1],
		["-g", 1], ["--glob", 1],
		["-t", 1], ["--type", 1], ["-T", 1], ["--type-not", 1],
	]),
	patternPositionals: 1,
};

const PATTERN_COMMAND_RULES: ReadonlyMap<string, PatternCommandRule> = new Map([
	["python", { scriptFlags: new Set(["-c"]), patternPositionals: 0 }],
	["python3", { scriptFlags: new Set(["-c"]), patternPositionals: 0 }],
	["node", { scriptFlags: new Set(["-e", "--eval", "-p", "--print"]), patternPositionals: 0 }],
	["bun", { scriptFlags: new Set(["-e", "--eval", "-p", "--print"]), patternPositionals: 0 }],
	["perl", { scriptFlags: new Set(["-e", "-E"]), patternPositionals: 0 }],
	["ruby", { scriptFlags: new Set(["-e"]), patternPositionals: 0 }],
	["grep", GREP_RULE],
	["egrep", GREP_RULE],
	["fgrep", GREP_RULE],
	["rg", GREP_RULE],
	["sed", { scriptFlags: new Set(["-e", "--expression"]), scriptFileFlags: new Set(["-f", "--file"]), patternPositionals: 1 }],
	["awk", { scriptFileFlags: new Set(["-f", "--file"]), valueFlags: new Map([["-F", 1], ["-v", 1]]), patternPositionals: 1 }],
	["gawk", { scriptFileFlags: new Set(["-f", "--file"]), valueFlags: new Map([["-F", 1], ["-v", 1]]), patternPositionals: 1 }],
	["nawk", { scriptFileFlags: new Set(["-f"]), valueFlags: new Map([["-F", 1], ["-v", 1]]), patternPositionals: 1 }],
	["jq", { scriptFileFlags: new Set(["-f", "--from-file"]), valueFlags: new Map([["--arg", 2], ["--argjson", 2]]), patternPositionals: 1 }],
]);

const URL_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;
const PARENT_TRAVERSAL_PATTERN = /(^|[/\\])\.\.($|[/\\])/;
const ENV_ASSIGNMENT_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*=/;
const REDIR_PREFIX_PATTERN = /^[0-9]*$/;
const MAX_RECURSION_DEPTH = 8;

/**
 * Lex a bash script into words, command separators, redirections, and nested
 * command substitution payloads (`$(...)` and backticks).
 * Handles single/double/ANSI-C quotes, backslash escapes, comments, and heredocs.
 */
function lexBash(input: string): LexResult {
	const tokens: Token[] = [];
	const nestedScripts: string[] = [];
	const pendingHeredocs: Array<{ delimiter: string; stripTabs: boolean }> = [];

	let i = 0;
	const n = input.length;

	const skipHeredocBodies = () => {
		while (pendingHeredocs.length > 0 && i < n) {
			const hd = pendingHeredocs.shift()!;
			while (i < n) {
				const lineStart = i;
				let lineEnd = input.indexOf("\n", i);
				if (lineEnd === -1) {
					lineEnd = n;
					i = n;
				} else {
					i = lineEnd + 1;
				}
				let line = input.slice(lineStart, lineEnd);
				if (line.endsWith("\r")) line = line.slice(0, -1);
				if (hd.stripTabs) {
					line = line.replace(/^\t+/, "");
				}
				if (line === hd.delimiter) {
					break;
				}
			}
		}
	};

	const readCommandSubstitution = (): string => {
		// Caller already consumed "$("
		const start = i;
		let depth = 1;
		while (i < n && depth > 0) {
			const ch = input[i];
			if (ch === "\\") {
				i += 2;
				continue;
			}
			if (ch === "'") {
				i++;
				while (i < n && input[i] !== "'") i++;
				if (i < n) i++;
				continue;
			}
			if (ch === '"') {
				i++;
				while (i < n && input[i] !== '"') {
					if (input[i] === "\\") {
						i += 2;
					} else if (input[i] === "$" && input[i + 1] === "(") {
						i += 2;
						depth++;
					} else {
						i++;
					}
				}
				if (i < n) i++;
				continue;
			}
			if (ch === "(") {
				depth++;
				i++;
				continue;
			}
			if (ch === ")") {
				depth--;
				if (depth === 0) {
					const inner = input.slice(start, i);
					i++; // consume closing ")"
					return inner;
				}
				i++;
				continue;
			}
			i++;
		}
		return input.slice(start, i);
	};

	const readBacktickSubstitution = (inDoubleQuote: boolean): string => {
		// Caller already consumed opening "`"
		let inner = "";
		while (i < n) {
			const ch = input[i];
			if (ch === "`") {
				i++;
				return inner;
			}
			if (ch === "\\" && i + 1 < n) {
				const next = input[i + 1];
				if (next === "$" || next === "`" || next === "\\" || (inDoubleQuote && next === '"')) {
					inner += next;
					i += 2;
					continue;
				}
			}
			inner += ch;
			i++;
		}
		return inner;
	};

	const readWord = (): { value: string; hadQuotes: boolean } => {
		let value = "";
		let hadQuotes = false;

		while (i < n) {
			const ch = input[i];

			// Stop at unquoted whitespace or shell metacharacters
			if (
				ch === " " ||
				ch === "\t" ||
				ch === "\r" ||
				ch === "\n" ||
				ch === ";" ||
				ch === "|" ||
				ch === "&" ||
				ch === "(" ||
				ch === ")" ||
				ch === "<" ||
				ch === ">"
			) {
				break;
			}

			if (ch === "\\") {
				if (i + 1 < n) {
					if (input[i + 1] === "\n") {
						i += 2;
						continue;
					}
					value += input[i + 1];
					i += 2;
				} else {
					i++;
				}
				continue;
			}

			if (ch === "'") {
				hadQuotes = true;
				i++;
				while (i < n && input[i] !== "'") {
					value += input[i++];
				}
				if (i < n) i++;
				continue;
			}

			if (ch === "$" && input[i + 1] === "'") {
				hadQuotes = true;
				i += 2;
				while (i < n && input[i] !== "'") {
					if (input[i] === "\\" && i + 1 < n) {
						value += input[i + 1];
						i += 2;
					} else {
						value += input[i++];
					}
				}
				if (i < n) i++;
				continue;
			}

			if (ch === '"') {
				hadQuotes = true;
				i++;
				while (i < n && input[i] !== '"') {
					const dc = input[i];
					if (dc === "\\" && i + 1 < n) {
						const next = input[i + 1];
						if (next === "\n") {
							i += 2;
							continue;
						}
						if (next === '"' || next === "\\" || next === "$" || next === "`") {
							value += next;
							i += 2;
							continue;
						}
						value += dc;
						i++;
						continue;
					}
					if (dc === "$" && input[i + 1] === "(") {
						i += 2;
						const sub = readCommandSubstitution();
						if (sub.trim()) nestedScripts.push(sub);
						value += `$(${sub})`;
						continue;
					}
					if (dc === "`") {
						i++;
						const sub = readBacktickSubstitution(true);
						if (sub.trim()) nestedScripts.push(sub);
						value += `\`${sub}\``;
						continue;
					}
					value += dc;
					i++;
				}
				if (i < n) i++;
				continue;
			}

			if (ch === "$" && input[i + 1] === "(") {
				if (input[i + 2] === "(") {
					// Arithmetic expansion $(( ... ))
					value += "$((";
					i += 3;
					let depth = 2;
					while (i < n && depth > 0) {
						if (input[i] === "(") depth++;
						else if (input[i] === ")") depth--;
						value += input[i++];
					}
					continue;
				}
				i += 2;
				const sub = readCommandSubstitution();
				if (sub.trim()) nestedScripts.push(sub);
				value += `$(${sub})`;
				continue;
			}

			if (ch === "`") {
				i++;
				const sub = readBacktickSubstitution(false);
				if (sub.trim()) nestedScripts.push(sub);
				value += `\`${sub}\``;
				continue;
			}

			value += ch;
			i++;
		}

		return { value, hadQuotes };
	};

	while (i < n) {
		const ch = input[i];

		// Horizontal whitespace
		if (ch === " " || ch === "\t" || ch === "\r") {
			i++;
			continue;
		}

		// Line continuation
		if (ch === "\\" && input[i + 1] === "\n") {
			i += 2;
			continue;
		}

		// Newline
		if (ch === "\n") {
			tokens.push({ kind: "sep", value: "\n" });
			i++;
			if (pendingHeredocs.length > 0) {
				skipHeredocBodies();
			}
			continue;
		}

		// Comment at token boundary
		if (ch === "#") {
			while (i < n && input[i] !== "\n") i++;
			continue;
		}

		// Operators & separators
		if (ch === ";") {
			if (input[i + 1] === ";") {
				tokens.push({ kind: "sep", value: ";;" });
				i += 2;
			} else {
				tokens.push({ kind: "sep", value: ";" });
				i++;
			}
			continue;
		}

		if (ch === "|") {
			if (input[i + 1] === "|") {
				tokens.push({ kind: "sep", value: "||" });
				i += 2;
			} else if (input[i + 1] === "&") {
				tokens.push({ kind: "sep", value: "|&" });
				i += 2;
			} else {
				tokens.push({ kind: "sep", value: "|" });
				i++;
			}
			continue;
		}

		if (ch === "&") {
			if (input[i + 1] === "&") {
				tokens.push({ kind: "sep", value: "&&" });
				i += 2;
			} else if (input[i + 1] === ">") {
				if (input[i + 2] === ">") {
					tokens.push({ kind: "redir", value: "&>>" });
					i += 3;
				} else {
					tokens.push({ kind: "redir", value: "&>" });
					i += 2;
				}
			} else {
				tokens.push({ kind: "sep", value: "&" });
				i++;
			}
			continue;
		}

		if (ch === "(" || ch === ")") {
			tokens.push({ kind: "sep", value: ch });
			i++;
			continue;
		}

		// Redirections (including heredoc / here-string)
		if (ch === "<" || ch === ">") {
			// Process substitution <(...) or >(...)
			if (input[i + 1] === "(") {
				i += 2;
				const sub = readCommandSubstitution();
				if (sub.trim()) nestedScripts.push(sub);
				continue;
			}
			if (ch === "<" && input[i + 1] === "<") {
				if (input[i + 2] === "<") {
					tokens.push({ kind: "redir", value: "<<<" });
					i += 3;
					continue;
				}
				const stripTabs = input[i + 2] === "-";
				i += stripTabs ? 3 : 2;
				while (i < n && (input[i] === " " || input[i] === "\t")) i++;
				const delimWord = readWord();
				if (delimWord.value) {
					pendingHeredocs.push({ delimiter: delimWord.value, stripTabs });
				}
				continue;
			}
			let op = ch;
			i++;
			if (i < n && (input[i] === ">" || input[i] === "<" || input[i] === "&" || input[i] === "|")) {
				op += input[i++];
			}
			tokens.push({ kind: "redir", value: op });
			continue;
		}

		// Word (or fd-prefixed redirection like `2>` or `1>>`)
		const word = readWord();
		if (
			!word.hadQuotes &&
			REDIR_PREFIX_PATTERN.test(word.value) &&
			word.value.length > 0 &&
			i < n &&
			(input[i] === ">" || input[i] === "<")
		) {
			const opStart = input[i++];
			let op = word.value + opStart;
			if (i < n && (input[i] === ">" || input[i] === "<" || input[i] === "&" || input[i] === "|")) {
				op += input[i++];
			}
			tokens.push({ kind: "redir", value: op });
			continue;
		}

		if (word.value.length > 0 || word.hadQuotes) {
			tokens.push({ kind: "word", value: word.value, hadQuotes: word.hadQuotes });
		}
	}

	return { tokens, nestedScripts };
}

function makeSpellings(argv: readonly string[]): string[] {
	if (argv.length === 0) return [];
	const primary = argv.join(" ");
	const spellings = [primary];

	const cmd = argv[0];
	if (cmd.includes("/")) {
		const base = path.posix.basename(cmd);
		if (base && base !== cmd) {
			spellings.push([base, ...argv.slice(1)].join(" "));
		}
	}
	return spellings;
}

function isRedirTargetPath(target: string): boolean {
	if (!target) return false;
	if (target === "-" || target.startsWith("&")) return false;
	if (target === "/dev/null" || target === "/dev/stdin" || target === "/dev/stdout" || target === "/dev/stderr") {
		return false;
	}
	return true;
}

function rejectNonPathToken(token: string): boolean {
	if (!token) return true;
	if (token.startsWith("-")) return true;
	const eqIndex = token.indexOf("=");
	const slashIndex = token.indexOf("/");
	if (eqIndex !== -1 && (slashIndex === -1 || eqIndex < slashIndex)) return true;
	if (URL_PATTERN.test(token)) return true;
	if (token.startsWith("@") && !token.startsWith("@/")) return true;
	return false;
}

function isPathShapedToken(token: string): boolean {
	if (rejectNonPathToken(token)) return false;
	if (token.startsWith(".")) return true;
	if (token.includes("/")) return true;
	if (splitHomePrefix(token) !== undefined) return true;
	if (PARENT_TRAVERSAL_PATTERN.test(token)) return true;
	return false;
}

function extractInlineShellPayload(argv: readonly string[]): string | null {
	const cmd = path.posix.basename(argv[0]);
	if (cmd === "eval") {
		const rest = argv.slice(1).filter((a) => a !== "--");
		return rest.length > 0 ? rest.join(" ") : null;
	}
	if (!SHELL_NAMES.has(cmd)) return null;

	for (let i = 1; i < argv.length; i++) {
		const arg = argv[i];
		if (arg === "--") break;
		if (arg === "-o" || arg === "+o") {
			i++; // skip option value (e.g. `-o pipefail`)
			continue;
		}
		if (arg === "-c" || (/^-[a-zA-Z]+$/.test(arg) && arg.includes("c"))) {
			return argv[i + 1] ?? null;
		}
		if (!arg.startsWith("-") && !arg.startsWith("+")) {
			break;
		}
	}
	return null;
}

interface UnwrappedResult {
	innerArgvs: string[][];
	inlineScripts: string[];
}

/**
 * Unwrap common indirection wrappers to inspect the command(s) they actually run.
 * Mirrors `@gotgenes/pi-permission-system`'s wrapper-deny propagation, WITHOUT any
 * synthetic `ask` floor!
 */
function unwrapIndirection(argv: readonly string[]): UnwrappedResult {
	const innerArgvs: string[][] = [];
	const inlineScripts: string[] = [];
	if (argv.length < 2) return { innerArgvs, inlineScripts };

	const cmd = path.posix.basename(argv[0]);

	// Shell -c / eval
	const payload = extractInlineShellPayload(argv);
	if (payload !== null) {
		inlineScripts.push(payload);
		return { innerArgvs, inlineScripts };
	}

	const pushIfNonEmpty = (slice: string[]) => {
		if (slice.length > 0) innerArgvs.push(slice);
	};

	if (cmd === "nohup") {
		let idx = 1;
		if (argv[idx] === "--") idx++;
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "time") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			idx++;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "command" || cmd === "builtin") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			idx++;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "exec") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			if (argv[idx] === "-a") {
				idx += 2;
				continue;
			}
			idx++;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "nice") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			if (argv[idx] === "-n" || argv[idx] === "--adjustment") {
				idx += 2;
				continue;
			}
			idx++;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "setsid") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			idx++;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "stdbuf") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			if (argv[idx] === "-i" || argv[idx] === "-o" || argv[idx] === "-e") {
				idx += 2;
				continue;
			}
			idx++;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "timeout") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			if (argv[idx] === "-k" || argv[idx] === "-s" || argv[idx] === "--kill-after" || argv[idx] === "--signal") {
				idx += 2;
				continue;
			}
			idx++;
		}
		// Skip duration positional
		idx++;
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "env") {
		let idx = 1;
		while (idx < argv.length) {
			const arg = argv[idx];
			if (arg === "--") {
				idx++;
				break;
			}
			if (arg === "-u" || arg === "--unset" || arg === "-C" || arg === "--chdir" || arg === "-S" || arg === "--split-string") {
				idx += 2;
				continue;
			}
			if (arg.startsWith("-") && arg !== "-") {
				idx++;
				continue;
			}
			if (ENV_ASSIGNMENT_PATTERN.test(arg)) {
				idx++;
				continue;
			}
			break;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "flock") {
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			if (argv[idx] === "--") {
				idx++;
				break;
			}
			if (argv[idx] === "-w" || argv[idx] === "--timeout" || argv[idx] === "--wait" || argv[idx] === "-E" || argv[idx] === "--conflict-exit-code") {
				idx += 2;
				continue;
			}
			if (argv[idx] === "-c" || argv[idx] === "--command") {
				if (argv[idx + 1]) inlineScripts.push(argv[idx + 1]);
				return { innerArgvs, inlineScripts };
			}
			idx++;
		}
		// Skip lockfile/fd positional
		idx++;
		if (argv[idx] === "-c" || argv[idx] === "--command") {
			if (argv[idx + 1]) inlineScripts.push(argv[idx + 1]);
			return { innerArgvs, inlineScripts };
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "sudo" || cmd === "doas") {
		const optsWithArg = cmd === "sudo"
			? new Set(["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U", "-R", "--user", "--group", "--chdir", "--prompt"])
			: new Set(["-u", "-C"]);
		let idx = 1;
		while (idx < argv.length) {
			const arg = argv[idx];
			if (arg === "--") {
				idx++;
				break;
			}
			if (optsWithArg.has(arg)) {
				idx += 2;
				continue;
			}
			if (arg.startsWith("-")) {
				idx++;
				continue;
			}
			if (ENV_ASSIGNMENT_PATTERN.test(arg)) {
				idx++;
				continue;
			}
			break;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "xargs") {
		const optsWithArg = new Set(["-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "--max-args", "--max-procs", "--delimiter", "--arg-file"]);
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			const arg = argv[idx];
			if (arg === "--") {
				idx++;
				break;
			}
			if (optsWithArg.has(arg)) {
				idx += 2;
				continue;
			}
			idx++;
		}
		pushIfNonEmpty(argv.slice(idx));
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "watch") {
		const optsWithArg = new Set(["-n", "--interval", "-d", "--differences"]);
		let idx = 1;
		while (idx < argv.length && argv[idx].startsWith("-")) {
			const arg = argv[idx];
			if (arg === "--") {
				idx++;
				break;
			}
			if (optsWithArg.has(arg)) {
				idx += 2;
				continue;
			}
			idx++;
		}
		// watch can take a single quoted shell command string or argv tokens
		if (idx < argv.length) {
			const rest = argv.slice(idx);
			if (rest.length === 1) {
				inlineScripts.push(rest[0]);
			} else {
				pushIfNonEmpty(rest);
			}
		}
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "find") {
		const execFlags = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
		for (let idx = 1; idx < argv.length; idx++) {
			if (execFlags.has(argv[idx])) {
				const start = idx + 1;
				let end = start;
				while (end < argv.length && argv[end] !== ";" && argv[end] !== "+") {
					end++;
				}
				pushIfNonEmpty(argv.slice(start, end));
				idx = end;
			}
		}
		return { innerArgvs, inlineScripts };
	}

	if (cmd === "fd") {
		const execFlags = new Set(["-x", "--exec", "-X", "--exec-batch"]);
		for (let idx = 1; idx < argv.length; idx++) {
			if (execFlags.has(argv[idx])) {
				const start = idx + 1;
				let end = start;
				while (end < argv.length && argv[end] !== ";") {
					end++;
				}
				pushIfNonEmpty(argv.slice(start, end));
				idx = end;
			}
		}
		return { innerArgvs, inlineScripts };
	}

	return { innerArgvs, inlineScripts };
}

function analyzeScriptInternal(
	script: string,
	cwd: string,
	homeDir: string,
	depth: number,
	commandsOut: ExtractedCommand[],
	pathsOut: ExtractedPathCandidate[],
): void {
	if (depth > MAX_RECURSION_DEPTH || !script.trim()) return;

	const { tokens, nestedScripts } = lexBash(script);

	// Split token stream into simple commands separated by operators
	interface RawUnit {
		words: Array<{ value: string; hadQuotes: boolean }>;
		redirTargets: string[];
		precedingSep: string | null;
	}

	const units: RawUnit[] = [];
	let currentWords: Array<{ value: string; hadQuotes: boolean }> = [];
	let currentRedirs: string[] = [];
	let currentPrecedingSep: string | null = null;

	const flushUnit = (nextSep: string | null) => {
		if (currentWords.length > 0 || currentRedirs.length > 0) {
			units.push({
				words: currentWords,
				redirTargets: currentRedirs,
				precedingSep: currentPrecedingSep,
			});
			currentWords = [];
			currentRedirs = [];
		}
		currentPrecedingSep = nextSep;
	};

	for (let i = 0; i < tokens.length; i++) {
		const tok = tokens[i];
		if (tok.kind === "sep") {
			flushUnit(tok.value);
			continue;
		}
		if (tok.kind === "redir") {
			if (tok.value !== "<<<") {
				const next = tokens[i + 1];
				if (next && next.kind === "word") {
					currentRedirs.push(next.value);
					i++;
				}
			} else {
				// Skip here-string operand token so it doesn't pollute argv
				if (tokens[i + 1]?.kind === "word") i++;
			}
			continue;
		}
		// Standalone unquoted `{` or `}` at command position acts as group separator
		if (!tok.hadQuotes && (tok.value === "{" || tok.value === "}") && currentWords.length === 0) {
			flushUnit(tok.value);
			continue;
		}
		currentWords.push({ value: tok.value, hadQuotes: tok.hadQuotes });
	}
	flushUnit(null);

	let effectiveCwd = cwd;

	const addPathCandidate = (rawToken: string, base: string, allowBareProbe: boolean) => {
		if (!rawToken) return;
		if (isPathShapedToken(rawToken)) {
			const resolved = resolveAccessPath(rawToken, { cwd, resolveBase: base, homeDir });
			if (resolved) pathsOut.push({ rawToken, resolved });
			return;
		}
		if (allowBareProbe && !rejectNonPathToken(rawToken)) {
			const resolved = resolveAccessPath(rawToken, { cwd, resolveBase: base, homeDir });
			if (resolved && pathExists(resolved.lexical)) {
				pathsOut.push({ rawToken, resolved });
			}
		}
	};

	const recordCommandAndUnwrap = (argv: readonly string[], base: string, unwrapDepth: number) => {
		if (argv.length === 0 || unwrapDepth > MAX_RECURSION_DEPTH) return;

		// Strip leading env assignments (`FOO=1 cmd`)
		let startIdx = 0;
		while (startIdx < argv.length && ENV_ASSIGNMENT_PATTERN.test(argv[startIdx])) {
			startIdx++;
		}
		const cleanArgv = argv.slice(startIdx);
		if (cleanArgv.length === 0) return;

		commandsOut.push({
			argv: cleanArgv,
			spellings: makeSpellings(cleanArgv),
			effectiveCwd: base,
		});

		const { innerArgvs, inlineScripts } = unwrapIndirection(cleanArgv);
		for (const inner of innerArgvs) {
			recordCommandAndUnwrap(inner, base, unwrapDepth + 1);
		}
		for (const inlineScript of inlineScripts) {
			analyzeScriptInternal(inlineScript, base, homeDir, depth + 1, commandsOut, pathsOut);
		}
	};

	for (const unit of units) {
		// Reset tracked `cd` across pipes, subshell exits, or fallback `||`
		if (
			unit.precedingSep === "|" ||
			unit.precedingSep === "|&" ||
			unit.precedingSep === ")" ||
			unit.precedingSep === "||"
		) {
			effectiveCwd = cwd;
		}

		// Always check redirection targets as paths
		for (const target of unit.redirTargets) {
			if (isRedirTargetPath(target)) {
				const resolved = resolveAccessPath(target, { cwd, resolveBase: effectiveCwd, homeDir });
				if (resolved) pathsOut.push({ rawToken: target, resolved });
			}
		}

		// Strip leading shell keywords (`if`, `then`, `do`, `else`, `elif`, `!`, `coproc`)
		let wordStart = 0;
		while (
			wordStart < unit.words.length &&
			!unit.words[wordStart].hadQuotes &&
			LEADING_KEYWORDS.has(unit.words[wordStart].value)
		) {
			wordStart++;
		}

		const words = unit.words.slice(wordStart);
		if (words.length === 0) continue;

		// Skip pure closing keywords (`fi`, `done`, `esac`)
		if (!words[0].hadQuotes && IGNORED_KEYWORDS.has(words[0].value)) {
			continue;
		}

		// Handle `for var in ...` header: check items after `in` for path candidates, don't treat as command
		if (!words[0].hadQuotes && (words[0].value === "for" || words[0].value === "select")) {
			const inIdx = words.findIndex((w, idx) => idx >= 2 && !w.hadQuotes && w.value === "in");
			if (inIdx !== -1) {
				for (const item of words.slice(inIdx + 1)) {
					addPathCandidate(item.value, effectiveCwd, true);
				}
			}
			continue;
		}

		// Strip leading VAR=val assignments
		let cmdStart = 0;
		while (cmdStart < words.length && ENV_ASSIGNMENT_PATTERN.test(words[cmdStart].value)) {
			cmdStart++;
		}
		const cmdWords = words.slice(cmdStart);
		if (cmdWords.length === 0) continue;

		const argv = cmdWords.map((w) => w.value);
		const cmdName = path.posix.basename(argv[0]);

		// Track literal `cd`
		if (cmdName === "cd") {
			const target = argv[1];
			if (!target) {
				effectiveCwd = homeDir;
			} else if (target === "-" || target.includes("$")) {
				effectiveCwd = cwd;
			} else {
				effectiveCwd = path.resolve(effectiveCwd, expandHomePath(target, homeDir));
			}
		}

		recordCommandAndUnwrap(argv, effectiveCwd, 0);

		// Extract path candidates from command arguments
		if (!PURE_PRINT_COMMANDS.has(cmdName)) {
			// Check argv[0] if it's an explicit path
			if (argv[0].includes("/") || argv[0].startsWith(".")) {
				addPathCandidate(argv[0], effectiveCwd, false);
			}

			const patternRule = PATTERN_COMMAND_RULES.get(cmdName);
			let patternConsumed = false;
			let positionalsSkipped = 0;
			let afterDoubleDash = false;

			for (let idx = 1; idx < argv.length; idx++) {
				const arg = argv[idx];

				// Skip commit/tag message argument to avoid false positives on prose
				if (
					!afterDoubleDash &&
					cmdName === "git" &&
					(argv[1] === "commit" || argv[1] === "tag") &&
					(arg === "-m" || arg === "--message")
				) {
					idx++;
					continue;
				}

				if (!afterDoubleDash && arg === "--") {
					afterDoubleDash = true;
					continue;
				}

				if (!afterDoubleDash && arg.startsWith("-")) {
					if (patternRule) {
						if (patternRule.scriptFlags?.has(arg)) {
							patternConsumed = true;
							idx++; // skip inline script/pattern
							continue;
						}
						if (patternRule.scriptFileFlags?.has(arg)) {
							patternConsumed = true;
							// Keep next argument as a path candidate!
							continue;
						}
						const valueArity = patternRule.valueFlags?.get(arg);
						if (valueArity !== undefined) {
							idx += valueArity; // skip non-path option value(s)
							continue;
						}
					}

					// Handle `--opt=value` (e.g. `--env-file=.env`), skipping inline script flags like `--eval=...`
					const eq = arg.indexOf("=");
					if (eq !== -1 && eq < arg.length - 1) {
						const flagName = arg.slice(0, eq);
						if (patternRule?.scriptFlags?.has(flagName)) {
							patternConsumed = true;
							continue;
						}
						if (patternRule?.valueFlags?.has(flagName)) {
							continue;
						}
						const optVal = arg.slice(eq + 1);
						addPathCandidate(optVal, effectiveCwd, true);
					}
					continue;
				}

				if (
					patternRule &&
					!patternConsumed &&
					positionalsSkipped < patternRule.patternPositionals
				) {
					positionalsSkipped++;
					continue;
				}

				addPathCandidate(arg, effectiveCwd, true);
			}
		}
	}

	// Recursively analyze extracted command substitutions `$(...)` and backticks
	for (const nested of nestedScripts) {
		analyzeScriptInternal(nested, cwd, homeDir, depth + 1, commandsOut, pathsOut);
	}
}

export function analyzeBashCommand(
	script: string,
	cwd: string,
	homeDir: string = homedir(),
): BashAnalysisResult {
	const commands: ExtractedCommand[] = [];
	const paths: ExtractedPathCandidate[] = [];
	analyzeScriptInternal(script, cwd, homeDir, 0, commands, paths);
	return { commands, paths };
}
