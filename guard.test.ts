import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { ConfigLoader, EXAMPLE_CONFIG_PATH, evaluateToolCall } from "./guard.ts";

const loader = new ConfigLoader(EXAMPLE_CONFIG_PATH);
const config = loader.load(true);
const HOME = homedir();

function evalCall(toolName: string, input: unknown, cwd = "/tmp") {
	return evaluateToolCall(toolName, input, config, { cwd, homeDir: HOME });
}

describe("pi-blacklist-guard: path rules (non-bash tools)", () => {
	it("blocks sensitive dotenv files across built-in and extension tools", () => {
		for (const tool of ["read", "write", "edit", "grep", "find", "ls", "custom_tool"]) {
			assert.equal(evalCall(tool, { path: ".env" }, "/work/app").blocked, true, `${tool} .env`);
			assert.equal(evalCall(tool, { path: "/work/app/.env.local" }, "/work/app").blocked, true, `${tool} .env.local`);
			assert.equal(evalCall(tool, { path: "sub/dir/.env.production" }, "/work/app").blocked, true, `${tool} sub/.env.production`);
		}
		assert.equal(evalCall("mcp", { arguments: { path: ".env" } }, "/work/app").blocked, true);
	});

	it("allows .env.example via last-match-wins", () => {
		assert.equal(evalCall("read", { path: ".env.example" }, "/work/app").blocked, false);
		assert.equal(evalCall("write", { path: "/work/app/.env.example" }, "/work/app").blocked, false);
		assert.equal(evalCall("edit", { path: "sub/.env.example" }, "/work/app").blocked, false);
	});

	it("blocks home credential paths across ~, $HOME, ${HOME}, file://, and @ prefixes", () => {
		assert.equal(evalCall("read", { path: "~/.ssh/id_rsa" }).blocked, true);
		assert.equal(evalCall("read", { path: `${HOME}/.ssh/config` }).blocked, true);
		assert.equal(evalCall("read", { path: "@~/.ssh/id_ed25519" }).blocked, true);
		assert.equal(evalCall("read", { path: `file://${HOME}/.pi/agent/auth.json` }).blocked, true);
		assert.equal(evalCall("custom_tool", { path: "$HOME/.aws/credentials" }).blocked, true);
		assert.equal(evalCall("custom_tool", { path: "${HOME}/.kube/config" }).blocked, true);
		assert.equal(evalCall("read", { path: "~/.netrc" }).blocked, true);
		assert.equal(evalCall("read", { path: "~/.docker/config.json" }).blocked, true);
	});

	it("allows normal files and policy/agent files without prompting", () => {
		assert.equal(evalCall("read", { path: "src/index.ts" }, "/work/app").blocked, false);
		assert.equal(evalCall("write", { path: `${HOME}/.pi/agent/state/pi-blacklist-guard/config.json` }).blocked, false);
		assert.equal(evalCall("edit", { path: `${HOME}/.pi/agent/agents/reviewer.md` }).blocked, false);
		assert.equal(evalCall("read", { path: "/tmp/some-log.txt" }, "/work/app").blocked, false);
	});

	it("catches symlinks aliasing .env (even if symlink is named .env.example)", () => {
		const dir = mkdtempSync(path.join(tmpdir(), "bg-test-"));
		try {
			const realEnv = path.join(dir, ".env");
			writeFileSync(realEnv, "SECRET=1\n");
			const safeLink = path.join(dir, "readme.txt");
			const trickyLink = path.join(dir, "fake.env.example");
			symlinkSync(realEnv, safeLink);
			symlinkSync(realEnv, trickyLink);

			const r1 = evalCall("read", { path: "readme.txt" }, dir);
			assert.equal(r1.blocked, true);
			assert.match(r1.reason ?? "", /resolved symlink/);

			const r2 = evalCall("read", { path: "fake.env.example" }, dir);
			assert.equal(r2.blocked, true);
			assert.match(r2.reason ?? "", /resolved symlink/);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});

describe("pi-blacklist-guard: bash command rules", () => {
	it("blocks direct blacklisted commands", () => {
		const denied = [
			"rm -rf /tmp/foo",
			"rm -fr ./build",
			"sudo ls -la",
			"sudo",
			"doas whoami",
			"git reset --hard",
			"git reset --hard HEAD~1",
			"git clean -fdx",
			"git push --force origin main",
			"git push -f",
			"mkfs /dev/sda1",
			"dd if=/dev/zero of=/dev/sda",
			"shutdown -h now",
			"reboot",
			"poweroff",
		];
		for (const command of denied) {
			const res = evalCall("bash", { command });
			assert.equal(res.blocked, true, `Expected deny for: ${command}`);
			assert.equal(res.surface, "bash", `Expected bash surface for: ${command}`);
		}
	});

	it("blocks chained, piped, substituted, env-prefixed, quoted, and absolute-path bypasses", () => {
		const denied = [
			"ls -la && rm -rf /tmp/x",
			"echo ok; git push -f origin dev",
			"cat a.txt || sudo rm /etc/hosts",
			"echo hi | sudo tee /etc/motd",
			"echo $(rm -rf /tmp/x)",
			"echo `sudo id`",
			"(git reset --hard HEAD)",
			"FOO=1 BAR=2 sudo ls",
			"'rm' -rf /tmp/x",
			'"su"do id',
			"/bin/rm -rf /tmp/x",
			"/usr/bin/sudo docker ps",
			"command rm -rf /tmp/x",
		];
		for (const command of denied) {
			const res = evalCall("bash", { command });
			assert.equal(res.blocked, true, `Expected deny for: ${command}`);
		}
	});

	it("blocks dangerous commands hidden inside indirection wrappers and inline shells", () => {
		const denied = [
			"nohup rm -rf /tmp/x &",
			"flock -n /tmp/a.lock rm -rf /tmp/x",
			"flock -n /tmp/a.lock -c 'git push -f'",
			"timeout 30 rm -rf /tmp/x",
			"env FOO=1 rm -rf /tmp/x",
			"time nice -n 10 rm -rf /tmp/x",
			"xargs -n 1 rm -rf",
			"find . -name '*.tmp' -exec rm -rf {} \\;",
			"fd tmp -x rm -rf {}",
			"bash -c 'cd /tmp && rm -rf x'",
			"sh -lc \"git reset --hard\"",
			"eval 'sudo id'",
			"watch -n 2 'git clean -fd'",
		];
		for (const command of denied) {
			const res = evalCall("bash", { command });
			assert.equal(res.blocked, true, `Expected deny for: ${command}`);
		}
	});

	it("blocks bash commands accessing blacklisted paths (including redirects, cd-relative, and symlinks)", () => {
		const dir = mkdtempSync(path.join(tmpdir(), "bg-bash-"));
		try {
			const sub = path.join(dir, "sub");
			mkdirSync(sub);
			const envFile = path.join(sub, ".env");
			writeFileSync(envFile, "K=V\n");
			symlinkSync(envFile, path.join(dir, "alias_file"));

			const denied = [
				"cat .env",
				"head -n 5 < .env",
				"echo FOO=1 >> .env.local",
				"cat ~/.ssh/id_rsa",
				'cat "$HOME/.aws/credentials"',
				"docker run --env-file=.env myapp",
				"jq . ~/.docker/config.json",
				"rg -e SECRET .env",
				"cd sub && cat .env",
				"cat alias_file",
			];
			for (const command of denied) {
				const res = evalCall("bash", { command }, dir);
				assert.equal(res.blocked, true, `Expected path deny for: ${command}`);
				assert.equal(res.surface, "path", `Expected path surface for: ${command}`);
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("allows benign wrapper commands, complex bash, heredocs, commit messages, and inline scripts", () => {
		const allowed = [
			"nohup flock -n ops/watch.lock python3 -B ops/watch.py job1",
			"flock -n ops/dispatch.lock python3 -B ops/preflight.py",
			'timeout 180 pi -p --no-session --no-tools --no-extensions "audit this"',
			"find ../trajs -maxdepth 3 -type f -printf '%s %p\\n' | head -30",
			"xargs -I{} grep -l foo {}",
			"env PYTHONPATH=. python3 -Bu fetch.py",
			"bash -c 'echo hello && ls -la'",
			'echo "never run rm -rf / or sudo"',
			'git commit -m "fix: avoid rm -rf and document .env"',
			'rg -n "rm -rf|sudo|\\.env" src/',
			"jq --arg k v '.env' config.json",
			"python3 -c 'print(\"rm -rf /tmp/a and foo/.env.prod\")'",
			"node -e 'console.log(\"sudo rm -rf /tmp/x\")'",
			"cat <<'EOF' > guide.md\nDo not run:\nrm -rf /\nsudo reboot\ncat ~/.ssh/id_rsa\nEOF",
			"cat .env.example",
			"cp .env.example config.sample",
			"rm temp.txt",
			"git status -sb",
			"git push origin feature-branch",
			"chmod +x build.py",
			"",
			"   # just a comment",
		];
		for (const command of allowed) {
			const res = evalCall("bash", { command }, "/tmp");
			assert.equal(res.blocked, false, `Unexpected block for "${command}": ${res.reason}`);
		}
	});
});
