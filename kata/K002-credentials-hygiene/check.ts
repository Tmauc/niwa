// K002 credentials-hygiene. Machine scope: ~/.ssh, its private keys and the known credential files are
// readable by their owner only. Repo scope: no credentials in a remote URL nor in the .npmrc, no .env
// file tracked by git, and the effective user.email the `identities` rules expect for the repository's path.
import { statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join } from "node:path";
import type { Scope } from "../../src/catalog";
import { kataParams } from "../../src/catalog";
import { type Env, finding, git, list, main, read, realPath, scopeOf, within } from "../../src/kit";
import { redact } from "../../src/redact";
import type { Finding } from "../../src/run";

export interface Params {
  /** Relative to the home folder. */
  credentialFiles: string[];
  envTemplateSuffixes: string[];
  identities: { path: string; email: string }[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

/** Group or other permission bits, as "0644"; undefined when only the owner has access, or when the file cannot be read (broken link). */
function loose(file: string): string | undefined {
  try {
    const mode = statSync(file).mode & 0o777;
    return mode & 0o077 ? `0${mode.toString(8)}` : undefined;
  } catch {
    return undefined;
  }
}

/** A regular file (a link followed to it); false for anything else or anything unreadable. */
const isFile = (file: string) => {
  try {
    return statSync(file).isFile();
  } catch {
    return false;
  }
};

/** By its header, after the blank lines that ssh accepts. */
const PRIVATE = /^\s*-----BEGIN [A-Z ]*PRIVATE KEY-----/;

/** No passphrase: whoever reads the file, any program of the user included, can use the key. A security key (sk-) needs the device. */
function usableAlone(key: string): boolean {
  if (/^-----BEGIN ENCRYPTED |^Proc-Type: .*ENCRYPTED/m.test(key)) return false;
  if (!/^-----BEGIN OPENSSH /m.test(key)) return true;
  const body = /KEY-----\s([\s\S]*?)-----END/.exec(key)?.[1] ?? "";
  // Magic, cipher and kdf after their length, no kdf option, one key, the length of its public part, then its type.
  const head = Buffer.from(body, "base64").toString("latin1");
  return head.startsWith("openssh-key-v1\0\0\0\0\x04none") && !head.startsWith("sk-", 47);
}

/** Keys ssh offers when the config names none. */
const DEFAULT_KEYS = ["id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk"].map((k) => `~/.ssh/${k}`);

/** The arguments of a line of ssh_config: quoted or not, up to a comment. */
const words = (text: string) => [...text.replace(/(^|\s)#.*$/, "").matchAll(/"([^"]*)"|\S+/g)].map((m) => m[1] ?? m[0]);
/** A pattern of a Host line: * and ? only. */
const pattern = (p: string) => new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*+/g, ".*").replaceAll("?", ".")}$`);

/** Hosts that ~/.ssh/config opens as root, with the keys offered. Match and Include are not followed. */
function rootHosts(config: string): { host: string; keys: string[] }[] {
  const blocks: { hosts: string[]; user?: string; keys: string[] }[] = [{ hosts: ["*"], keys: [] }];
  for (const line of config.split(/\r?\n/)) {
    const m = /^\s*([a-z]\w*)(?:\s*=\s*|\s+)(.+)$/i.exec(line);
    const [value, ...more] = words(m?.[2] ?? "");
    if (!m || value === undefined) continue;
    const keyword = m[1]!.toLowerCase();
    const block = blocks.at(-1)!;
    if (keyword === "host") blocks.push({ hosts: [value, ...more], keys: [] });
    else if (keyword === "match") blocks.push({ hosts: [], keys: [] });
    else if (keyword === "user") block.user ??= value;
    else if (keyword === "identityfile") block.keys.push(value.replace(/^%d(?=\/)/, "~"));
  }
  const applies = (hosts: string[], host: string) => !hosts.some((p) => p.startsWith("!") && pattern(p.slice(1)).test(host)) && hosts.some((p) => pattern(p).test(host));
  const names = new Set(blocks.flatMap((b) => b.hosts).filter((p) => !/[*?!]/.test(p)));
  return [...names].flatMap((host) => {
    // As ssh: the first User met wins, and the keys add up.
    const applied = blocks.filter((b) => applies(b.hosts, host));
    if (applied.find((b) => b.user !== undefined)?.user !== "root") return [];
    const keys = applied.flatMap((b) => b.keys);
    return [{ host, keys: keys.length > 0 ? keys : DEFAULT_KEYS }];
  });
}

function machine(home: string, params: Params): Finding[] | { skip: string } {
  if (process.platform === "win32") return { skip: "POSIX permissions: not applicable on Windows (and repositories are checked separately)" };
  const out: Finding[] = [];
  const ssh = join(home, ".ssh");
  const entries = list(ssh);
  if (entries) {
    const mode = loose(ssh);
    if (mode) out.push(finding("SSH-PERMS", "high", `~/.ssh has mode ${mode}: other accounts on the machine can read it. chmod 700 ~/.ssh`, ".ssh"));
    for (const { name } of entries) {
      const file = join(ssh, name);
      // A private key by its header, never its content; read() passes over links that lead nowhere, FIFOs and devices.
      if (!PRIVATE.test(read(file) ?? "")) continue;
      const keyMode = loose(file);
      if (keyMode) out.push(finding("SSH-PERMS", "high", `private key ~/.ssh/${name} has mode ${keyMode}: readable by other accounts (and refused by ssh). chmod 600 ~/.ssh/${name}`, `.ssh/${name}`));
    }
    for (const { host, keys } of rootHosts(read(join(ssh, "config")) ?? "")) {
      const open = [...new Set(keys)].filter((k) => {
        const key = read(k.startsWith("~/") ? join(home, k.slice(2)) : k) ?? "";
        return PRIVATE.test(key) && usableAlone(key);
      });
      if (open.length === 0) continue;
      out.push(finding("SSH-ROOT-KEY", "high",
        `ssh ${host} logs in as root with a key that has no passphrase (${open.join(", ")}): any program running as this user, an agent included, controls that machine. Protect the key (ssh-keygen -p -f <key>, with ssh-agent), or log in as a user with few rights, or restrict the key on ${host} (from=, command=, restrict in authorized_keys).`,
        ".ssh/config", host));
    }
  }
  for (const relPath of params.credentialFiles) {
    const file = join(home, relPath);
    if (!isFile(file)) continue;
    const mode = loose(file);
    if (mode) out.push(finding("CRED-PERMS", "high", `~/${relPath} (credentials) has mode ${mode}: readable by other accounts. chmod 600 ~/${relPath}`, relPath));
  }
  return out;
}

/**
 * The user info of a URL (`user:pass` of `https://user:pass@host`), up to the last @ of the URL (a
 * password may hold an @ or a /); undefined without one.
 */
const userInfo = (text: string) => /[a-z][\w+.-]*:\/\/([^\s]+)@[^@\s]*$/i.exec(text)?.[1];
/** A password (user:pass), a known token shape, or a long opaque word (a token without user name). */
const isCredential = (user: string) => user.includes(":") || redact(user) !== user || /^[\w-]{30,}$/.test(user);
/** The URL without its user info. */
const bare = (url: string) => url.replace(/:\/\/[^\s]+@(?=[^@\s]*$)/, "://");

/**
 * Credentials written in the repository's own config (.git/config): in a URL (remote, pushurl, a
 * submodule, the key of url.<base>.insteadOf) or an http.extraHeader. The user's global config is
 * not the repository's and is left out.
 */
function configCredentials(dir: string, env: Env): Finding[] {
  // -z: key, newline, value, NUL; exit 1 when nothing matches.
  const entries = git(dir, ["config", "--local", "-z", "--get-regexp", "."], env, [0, 1]).out.split("\0").filter(Boolean);
  const fix = "use a credential manager (gh auth setup-git, git-credential-manager, osxkeychain)";
  return entries.flatMap((entry) => {
    const [key = "", value = ""] = entry.split(/\n(.*)/s);
    const lower = key.toLowerCase();
    if (/^http\..*extraheader$/.test(lower)) {
      if (!/^\s*authorization\s*:/i.test(value)) return [];
      return [finding("GIT-URL-TOKEN", "high",
        `${key}: a plaintext Authorization header in .git/config (readable by any tool). Revoke it, then git config --local --unset-all ${key}; and ${fix}.`, ".git/config", key)];
    }
    for (const text of [value, key.replace(/\.insteadof$|\.pushinsteadof$/i, "")]) {
      const user = userInfo(text);
      if (!user || !isCredential(user)) continue;
      const remote = /^remote\.(.+)\.(url|pushurl)$/i.exec(key);
      const how = remote
        ? `git remote set-url ${remote[2]!.toLowerCase() === "pushurl" ? "--push " : ""}${remote[1]} ${bare(value)}`
        : text === value
          ? `git config --local ${key} ${bare(value)}`
          : `git config --local --remove-section ${key.replace(/\.[^.]+$/, "")}`;
      return [finding("GIT-URL-TOKEN", "high",
        `${remote ? `remote "${remote[1]}"` : key}: the URL contains a plaintext credential (readable by any tool, copied into logs). Revoke it, then: ${how}; and ${fix}.`,
        ".git/config", key)];
    }
    return [];
  });
}

/** Tokens written in clear in the repository's .npmrc (not a ${VAR} reference). */
function npmrcTokens(dir: string): Finding[] {
  const text = read(join(dir, ".npmrc")) ?? "";
  return text.split("\n").flatMap((line, i) => {
    const m = /^\s*([^#;=\s][^=]*?(?:_authToken|_auth|_password))\s*=\s*(\S.*)$/.exec(line);
    // A registry URL with a password in it (registry=https://user:pass@host/) is one too.
    const url = /^\s*([^#;=\s][^=]*?)\s*=\s*(\S.*)$/.exec(line);
    const user = url && userInfo(url[2]!);
    if (!m && user && isCredential(user)) {
      return [finding("NPMRC-TOKEN", "high",
        `.npmrc: the URL of ${url![1]} contains a plaintext credential. Revoke it, then remove the credential from the URL and provide it through //<host>/:_authToken=\${NPM_TOKEN} and the environment.`,
        ".npmrc", url![1], i + 1)];
    }
    if (!m || /^\$\{\w+\}$/.test(m[2]!.trim())) return [];
    return [finding("NPMRC-TOKEN", "high",
      `.npmrc: ${m[1]} is in plaintext. Revoke it, then write ${m[1]}=\${NPM_TOKEN} and provide NPM_TOKEN through the environment (or npm login, which writes it to ~/.npmrc).`,
      ".npmrc", m[1], i + 1)];
  });
}

function trackedEnv(dir: string, params: Params, env: Env): Finding[] {
  const files = git(dir, ["ls-files", "-z"], env).out.split("\0").filter(Boolean);
  // .env, .env.local, .env-prod, .envrc (direnv), whatever the case.
  return files
    .filter((f) => /^\.env(?:[.\-_].*|rc)?$/i.test(basename(f)) && !params.envTemplateSuffixes.some((s) => basename(f).toLowerCase().endsWith(`.${s.toLowerCase()}`)))
    .map((f) => finding("ENV-TRACKED", "high",
      `${f} is tracked by git: its values are in the history and leave with every push. git rm --cached '${f}'; add "${basename(f)}" to .gitignore; revoke the secrets it contained; if it contains none, rename it to ${basename(f)}.example.`,
      f));
}

const expand = (p: string) => (p === "~" ? homedir() : p.startsWith("~/") ? join(homedir(), p.slice(2)) : p);

function identity(dir: string, params: Params, env: Env, platform: NodeJS.Platform = process.platform): Finding[] {
  const here = realPath(dir);
  const rule = params.identities
    .map((r) => ({ ...r, root: realPath(expand(r.path)) }))
    .filter((r) => within(here, r.root, platform))
    .sort((a, b) => b.root.length - a.root.length)[0];
  if (!rule) return [];
  const email = git(dir, ["config", "user.email"], env, [0, 1]).out;
  if (email.toLowerCase() === rule.email.toLowerCase()) return [];
  return [finding("IDENTITY", "medium",
    `effective user.email ${email ? `"${email}"` : "missing"}, expected "${rule.email}" under ${rule.path}: commits would go out under the wrong identity. git config user.email ${rule.email}; for all these repositories, in ~/.gitconfig: [includeIf "gitdir:${rule.path.replace(/\/?$/, "/")}"] path = <a file with [user] email = ${rule.email}>.`,
    undefined, rule.path)];
}

function validate(params: Params): void {
  const ok = (v: unknown) => typeof v === "string" && v.trim() !== "";
  for (const [i, r] of params.identities.entries()) {
    const rule = r as Partial<Params["identities"][number]> | null;
    if (typeof rule !== "object" || rule === null || !ok(rule.path) || !ok(rule.email) || Object.keys(rule).some((k) => k !== "path" && k !== "email")) {
      throw new Error(`identities[${i}]: { "path": "~/folder", "email": "address" } expected`);
    }
    if (!isAbsolute(expand(rule.path!))) throw new Error(`identities[${i}].path: absolute path or path starting with ~/ expected`);
  }
}

export function check(target: string, scope: Scope, params: Params = DEFAULTS, env: Env = process.env): Finding[] | { skip: string } {
  validate(params);
  if (scope === "machine") return machine(target, params);
  return [...configCredentials(target, env), ...npmrcTokens(target), ...trackedEnv(target, params, env), ...identity(target, params, env)];
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir(), scopeOf(process.env)));
