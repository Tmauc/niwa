// The only code that writes in a repository, for an apply script: whether a file may be written, the
// diff shown first, atomic writes, and everything put back when the result is not the expected one.
// The repository is hostile (see kit.ts): a link may lead anywhere, its git config names programs.
import { createHash, randomBytes } from "node:crypto";
import { type Stats, closeSync, constants, fchmodSync, fstatSync, fsyncSync, linkSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { withSignals } from "./apply";
import { type Env, UID, git, lstat, realPath, within } from "./kit";
import { clean, inert, redact } from "./redact";

/** A file of the repository (path with /) and its text before (undefined: created) and after. */
export interface Edit {
  path: string;
  before: string | undefined;
  after: string;
}

/** A config file is far smaller. */
const MAX_EDIT = 1024 * 1024;

/** Why `root` or one of its ancestors is a symbolic link, undefined otherwise (macOS /var and /tmp aliases accepted). */
export function linkedAncestor(root: string, platform: NodeJS.Platform = process.platform): string | undefined {
  for (let dir = root; dir !== dirname(dir); dir = dirname(dir)) {
    if (!lstat(dir)?.isSymbolicLink()) continue;
    // macOS exposes the system temporary folders through these aliases.
    if (platform === "darwin" && ["/var", "/tmp"].includes(dir) && realpathSync(dir) === `/private${dir}`) continue;
    return "symbolic link";
  }
  return undefined;
}

/** Why a path must not be written, undefined when it may: a regular file (or nothing yet) really inside the repository, no link on the way. */
export function misplaced(root: string, path: string): string | undefined {
  if (linkedAncestor(root)) return "symbolic link to repository";
  const real = realpathSync(root);
  const file = join(real, path);
  const st = lstat(file);
  if (st?.isSymbolicLink()) return "symbolic link";
  if (file === real || !within(file, real) || realPath(file) !== file) return "reached through a symbolic link, or outside the repository";
  if (st && !st.isFile()) return "not a regular file";
  if (st && st.nlink !== 1) return "hard link";
  if (st && (st.mode & 0o7000)) return "special permission bits";
  for (let dir = dirname(file); dir !== real; dir = dirname(dir)) {
    if (lstat(join(dir, ".git"))) return "inside a nested repository";
  }
  return lstat(dirname(file))?.isDirectory() ? undefined : "its folder does not exist";
}

/** The exact text of a file, undefined when missing. Throws when writing it back could change something else (not UTF-8). */
export function readText(root: string, path: string): string | undefined {
  const st = lstat(join(root, path));
  if (!st) return undefined;
  if (st.size > MAX_EDIT) throw new Error("over 1 MB");
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(readFileSync(join(root, path)));
  } catch {
    throw new Error("unreadable, or not UTF-8");
  }
}

/**
 * Settings that make git run a program or use another transport. core.hooksPath is left out: husky
 * sets it in most repositories that have it, and niwa never runs a hook.
 */
const RUNS =
  /^(?:core\.(?:fsmonitor|sshcommand|pager|editor|askpass|gitproxy|alternaterefscommand)|sequence\.editor|pager\..*|diff\.external|diff\..*\.(?:textconv|command)|filter\..*\.(?:clean|smudge|process)|merge\..*\.driver|(?:merge|diff)tool\..*\.cmd|gpg\.(?:.*\.)?program|credential\.(?:.*\.)?helper|protocol\.(?:.*\.)?allow|remote\..*\.(?:uploadpack|receivepack|vcs)|extensions\.partialclone)$/;

/** Names of the settings of the repository's own git config (includes followed) that would run a program. */
export function programs(root: string, env: Env): string[] {
  const parts = git(root, ["config", "--list", "--show-scope", "-z"], env).out.split("\0");
  const out = new Set<string>();
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const [name = "", ...value] = parts[i + 1]!.split("\n");
    const own = parts[i] === "local" || parts[i] === "worktree";
    // core.fsmonitor = true is git's built-in daemon, not a program of the repository.
    if (own && ((RUNS.test(name) && !/^(?:true|false)?$/.test(value.join("\n"))) || /^ext::/.test(value.join("\n")) || name.startsWith("url.ext::"))) out.add(clean(name, 100));
  }
  return [...out];
}

const blob = (text: string, oid: string) => {
  const data = Buffer.from(text);
  return createHash(oid.length === 64 ? "sha256" : "sha1").update(`blob ${data.length}\0`).update(data).digest("hex") === oid;
};

/**
 * Why git could not give a file back as it is, undefined when HEAD, the index and the working tree hold
 * the same content. Hashed here rather than by git, which would run the filters of the repository. Line
 * endings alone may differ (core.autocrlf, the default of Git for Windows).
 */
function uncommitted(root: string, path: string, text: string | undefined, head: Map<string, string>, index: Map<string, string>): string | undefined {
  const entry = head.get(path);
  if (text === undefined) return entry || index.has(path) ? "deleted, not committed" : undefined;
  if (!entry) return index.has(path) ? "added, not committed" : "not tracked by git";
  const [mode, oid] = entry.split(" ");
  const executable = ((lstat(join(root, path))?.mode ?? 0) & 0o100) !== 0;
  if (!oid || !/^100(?:644|755)$/.test(mode!) || (process.platform !== "win32" && executable !== (mode === "100755"))) return "uncommitted changes";
  return index.get(path) === entry && (blob(text, oid) || blob(text.replaceAll("\r\n", "\n"), oid)) ? undefined : "uncommitted changes";
}

/** Every reason not to write these edits (none: they may be written). One is enough to write nothing. */
export function refusals(root: string, edits: Edit[], env: Env): string[] {
  if (edits.length === 0) return [];
  const out = programs(root, env).map((name) => `the repository's git config sets ${name}, which can run a program: check it, then remove it`);
  // <mode> blob <oid>\t<path> (ls-tree), <mode> <oid> <stage>\t<path> (ls-files)
  const entries = (args: string[], field: number) =>
    new Map(git(root, args, env).out.split("\0").filter(Boolean).map((line): [string, string] => {
      const fields = line.split(/[ \t]/, 3);
      const unmerged = field === 1 && fields[2] !== "0";
      return [line.slice(line.indexOf("\t") + 1), unmerged ? "unmerged" : `${fields[0]} ${fields[field]}`];
    }));
  // Without a commit yet, git holds nothing to give back: each file is refused, with that reason.
  const born = git(root, ["rev-parse", "-q", "--verify", "--end-of-options", "HEAD"], env, [0, 1]).out !== "";
  const head = born ? entries(["ls-tree", "-r", "-z", "--full-tree", "HEAD"], 2) : new Map<string, string>();
  const index = entries(["ls-files", "-s", "-z"], 1);
  const foldCase = process.platform === "win32" || process.platform === "darwin" || git(root, ["config", "--bool", "--get", "core.ignorecase"], env, [0, 1]).out === "true";
  const spelled = new Map<string, string | null>();
  if (foldCase) {
    for (const name of [...head.keys(), ...index.keys()]) {
      const key = name.normalize().toLowerCase();
      spelled.set(key, spelled.has(key) && spelled.get(key) !== name ? null : name);
    }
  }
  for (const { path, before } of edits) {
    const other = spelled.get(path.normalize().toLowerCase());
    const why = misplaced(root, path) ?? (other !== undefined && other !== path ? "different spelling in git" : uncommitted(root, path, before, head, index));
    if (why) out.push(`${clean(path, 300)}: ${why}`);
  }
  return out;
}

/** The edits as a unified diff, made by git on two private folders (never on the repository), made inert for the terminal. */
export function diffText(edits: Edit[], env: Env): string {
  const dir = mkdtempSync(join(tmpdir(), "niwa-apply-"));
  try {
    for (const side of ["a", "b"]) mkdirSync(join(dir, side));
    for (const e of edits) {
      for (const [side, text] of [["a", e.before], ["b", e.after]] as const) {
        if (text === undefined) continue;
        mkdirSync(dirname(join(dir, side, e.path)), { recursive: true });
        writeFileSync(join(dir, side, e.path), text);
      }
    }
    const args = ["-c", "core.autocrlf=false", "diff", "--no-index", "--no-ext-diff", "--no-textconv", "--no-color", "--no-prefix", "--text", "--", "a", "b"];
    const lines = git(dir, args, env, [0, 1]).out.split("\n");
    return lines.filter((l) => !/^(?:diff --git|index) /.test(l)).map((l) => redact(inert(l)).trimEnd()).join("\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

type Stat = NonNullable<ReturnType<typeof lstat>>;
const sameFile = (a: Stat | undefined, b: Stat | undefined) => a?.dev === b?.dev && a?.ino === b?.ino && a?.mode === b?.mode;

/** Prepare both versions before publishing anything, so even rollback needs no more file data on disk. */
function stage(dir: string, text: string, mode: number) {
  const path = join(dir, `.niwa-${randomBytes(8).toString("hex")}.tmp`);
  const fd = openSync(path, "wx", 0o600);
  try {
    try {
      writeFileSync(fd, text);
      if (process.platform !== "win32") fchmodSync(fd, mode);
      fsyncSync(fd);
      return { path, stat: fstatSync(fd) };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    rmSync(path, { force: true });
    throw error;
  }
}

function prepare(root: string, edit: Edit, cleanup: (() => void)[]) {
  const { path, before, after } = edit;
  const target = join(root, path);
  const parent = dirname(target);
  const check = () => {
    const why = misplaced(root, path);
    if (why) throw new Error(`${path}: ${why}`);
  };
  check();
  // On Linux the descriptor keeps staging, rename and cleanup in the opened directory even if its name changes.
  const fd = process.platform === "linux" ? openSync(parent, constants.O_DIRECTORY | constants.O_NOFOLLOW) : undefined;
  if (fd !== undefined) cleanup.push(() => closeSync(fd));
  const dir = fd === undefined ? parent : `/proc/self/fd/${fd}`;
  const folder = fd === undefined ? lstat(parent) : fstatSync(fd);
  const file = join(dir, basename(path));
  const original = lstat(file);
  const unchanged = (expected: Stat | undefined, text: string | undefined) => {
    check();
    if (!sameFile(folder, lstat(parent)) || !sameFile(expected, lstat(file)) || readText(dir, basename(path)) !== text) throw new Error("changed meanwhile");
  };
  unchanged(original, before);
  const save = (text: string) => {
    const tmp = stage(dir, text, (original?.mode ?? 0o644) & 0o777);
    const intact = () => sameFile(tmp.stat, lstat(tmp.path)) && lstat(tmp.path)?.nlink === 1;
    cleanup.push(() => {
      if ((fd !== undefined || sameFile(folder, lstat(parent))) && intact()) unlinkSync(tmp.path);
    });
    return () => {
      if (!intact() || readText(dir, basename(tmp.path)) !== text) throw new Error("temporary file changed meanwhile");
      return tmp;
    };
  };
  const next = save(after);
  const backup = before === undefined ? undefined : save(before);
  let written: Stat;
  return {
    publish() {
      const tmp = next();
      unchanged(original, before);
      if (backup) renameSync(tmp.path, file);
      else {
        linkSync(tmp.path, file); // exclusive creation, never overwrite a file that appeared meanwhile
        unlinkSync(tmp.path);
      }
      written = tmp.stat;
    },
    validate: () => unchanged(written, after),
    restore() {
      const tmp = backup?.();
      unchanged(written, after);
      if (tmp) renameSync(tmp.path, file);
      else unlinkSync(file);
    },
  };
}

/** A file replaced by another writer is left alone, including during rollback. */
export async function writeVerified(root: string, edits: Edit[], verify: () => Promise<string[]>): Promise<string[]> {
  return withSignals((signal) =>
    transaction(root, edits, async () => {
      const problems = await verify();
      const interrupted = signal();
      return interrupted ? [interrupted, ...problems] : problems;
    }),
  );
}

async function transaction(root: string, edits: Edit[], verify: () => Promise<string[]>): Promise<string[]> {
  const cleanup: (() => void)[] = [];
  const done: ({ path: string } & ReturnType<typeof prepare>)[] = [];
  let problems: string[] = [];
  let path: string | undefined;
  try {
    const batch = edits.map((e) => {
      path = e.path;
      return { path, ...prepare(root, e, cleanup) };
    });
    for (const item of batch) {
      path = item.path;
      item.publish();
      done.push(item);
    }
    path = undefined;
    problems = await verify();
    if (!problems.length) {
      for (const item of done) {
        path = item.path;
        item.validate();
      }
    }
  } catch (error) {
    problems = [clean((path ? `${path}: ` : "") + (error as Error).message)];
  }
  if (problems.length) {
    for (const item of done.reverse()) {
      try {
        item.restore();
      } catch (error) {
        problems.push(`${clean(item.path, 300)} not restored: ${clean((error as Error).message, 200)}`);
      }
    }
  }
  for (const release of cleanup.reverse()) {
    try {
      release();
    } catch (error) {
      problems.push(`temporary file cleanup failed: ${clean((error as Error).message, 200)}`);
    }
  }
  return problems;
}

/** Identity snapshot of a file or directory verified before a mode-only change (fchmod). */
export interface ModeIdentity {
  dev: number;
  ino: number;
  uid: number;
  mode: number;
  nlink: number;
}

/** A permission tightening that only removes bits (never adds one, never reads file contents). */
export interface ModeChange {
  path: string;
  isDir: boolean;
  from: number;
  to: number;
  identity: ModeIdentity;
}

export interface ModeOptions {
  /** Expected owner uid (defaults to current process uid). */
  uid?: number;
  platform?: NodeJS.Platform;
  /** Override only for testing unprivileged failure modes such as EROFS. */
  fchmod?: (fd: number, mode: number) => void;
}

export const formatMode = (mode: number) => `0${(mode & 0o777).toString(8).padStart(3, "0")}`;

const modeIdentity = (st: Stats): ModeIdentity => ({
  dev: st.dev,
  ino: st.ino,
  uid: st.uid,
  mode: st.mode,
  // The link count of a folder moves with what is created in it (any entry on APFS): only a file's says something.
  nlink: st.isDirectory() ? 1 : st.nlink,
});

const sameModeIdentity = (a: ModeIdentity, b: ModeIdentity) =>
  a.dev === b.dev && a.ino === b.ino && a.uid === b.uid && a.mode === b.mode && a.nlink === b.nlink;

function modeError(error: unknown, path?: string): Error {
  const code = (error as { code?: string }).code;
  if (code === "ELOOP" || (code === "ENOTDIR" && path && lstat(path)?.isSymbolicLink())) return new Error("symbolic link");
  if (code === "ENOTDIR") return new Error("not a directory");
  if (code === "ENOENT") return new Error("missing");
  if (code === "EACCES") return new Error("permission denied");
  return error instanceof Error ? error : new Error(String(error));
}

function validateModePath(home: string, relPath: string, platform: NodeJS.Platform): string[] {
  if (platform === "win32") throw new Error("POSIX permissions are not supported on Windows");
  if (linkedAncestor(home, platform)) throw new Error("symbolic link to home folder");
  if (!relPath || isAbsolute(relPath) || relPath.includes("\0") || relPath.includes("\\")) {
    throw new Error("outside the home folder or invalid path");
  }
  const segs = relPath.split("/");
  if (segs.some((s) => !s || s === "." || s === "..")) {
    throw new Error("outside the home folder or invalid path");
  }
  return segs;
}

/**
 * Opens `home/relPath` without following any symbolic link along the path and without reading a
 * single byte of file content. On Linux, walks segment by segment through pinned `/proc/self/fd`
 * directory descriptors with O_DIRECTORY | O_NOFOLLOW; on macOS, checks every segment with lstat,
 * realPath and `within` before opening the final segment with O_NOFOLLOW.
 */
function openModeTarget(home: string, relPath: string, isDir: boolean, opts: ModeOptions = {}): { fd: number; identity: ModeIdentity } {
  const platform = opts.platform ?? process.platform;
  const expectedUid = opts.uid ?? UID;
  const segs = validateModePath(home, relPath, platform);
  const realHome = realpathSync(home);
  const target = join(realHome, ...segs);
  if (target === realHome || !within(target, realHome)) throw new Error("outside the home folder");

  const useProcFd = platform === "linux";
  const dirFlags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  const openDir = (path: string) => {
    try {
      return openSync(path, dirFlags);
    } catch (error) {
      throw modeError(error, path);
    }
  };

  let curFd: number | undefined;
  let curPath = realHome;
  try {
    if (useProcFd) {
      curFd = openDir(realHome);
      const rootSt = fstatSync(curFd);
      if (!rootSt.isDirectory()) throw new Error("home folder is not a directory");
      if (expectedUid !== undefined && rootSt.uid !== expectedUid) throw new Error("home folder owned by another user");
    } else {
      const rootSt = lstat(realHome);
      if (!rootSt || rootSt.isSymbolicLink() || !rootSt.isDirectory()) throw new Error("home folder is not a directory");
      if (expectedUid !== undefined && rootSt.uid !== expectedUid) throw new Error("home folder owned by another user");
    }

    for (const seg of segs.slice(0, -1)) {
      curPath = join(curPath, seg);
      if (useProcFd) {
        const nextFd = openDir(`/proc/self/fd/${curFd}/${seg}`);
        closeSync(curFd!);
        curFd = nextFd;
        const st = fstatSync(curFd);
        if (!st.isDirectory()) throw new Error("parent is not a directory");
        if (expectedUid !== undefined && st.uid !== expectedUid) throw new Error("parent folder owned by another user");
      } else {
        const st = lstat(curPath);
        if (!st) throw new Error("missing parent folder");
        if (st.isSymbolicLink()) throw new Error("symbolic link");
        if (!st.isDirectory()) throw new Error("parent is not a directory");
        if (expectedUid !== undefined && st.uid !== expectedUid) throw new Error("parent folder owned by another user");
        if (realPath(curPath) !== curPath || !within(curPath, realHome)) throw new Error("outside the home folder");
      }
    }

    const name = segs.at(-1)!;
    const finalPath = useProcFd ? `/proc/self/fd/${curFd}/${name}` : join(curPath, name);
    if (!useProcFd) {
      const pre = lstat(finalPath);
      if (!pre) throw new Error("missing");
      if (pre.isSymbolicLink()) throw new Error("symbolic link");
      if (realPath(finalPath) !== finalPath || !within(finalPath, realHome)) throw new Error("outside the home folder");
    }

    let fd: number;
    try {
      fd = openSync(finalPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | (isDir ? constants.O_DIRECTORY : 0));
    } catch (error) {
      throw modeError(error, finalPath);
    }
    try {
      const st = fstatSync(fd);
      if (isDir ? !st.isDirectory() : !st.isFile()) throw new Error(isDir ? "not a directory" : "not a regular file");
      if (expectedUid !== undefined && st.uid !== expectedUid) throw new Error("owned by another user");
      if (!isDir && st.nlink !== 1) throw new Error(`hard link (${st.nlink} names)`);
      if (st.mode & 0o7000) throw new Error("special permission bits");
      if (!(st.mode & 0o400)) throw new Error("not readable by owner");
      if (!useProcFd) {
        const post = lstat(finalPath);
        if (!post || post.isSymbolicLink() || !sameModeIdentity(modeIdentity(st), modeIdentity(post))) {
          throw new Error("changed meanwhile");
        }
        if (realPath(finalPath) !== finalPath || !within(finalPath, realHome)) throw new Error("outside the home folder");
      }
      return { fd, identity: modeIdentity(st) };
    } catch (error) {
      closeSync(fd);
      throw error;
    }
  } finally {
    if (curFd !== undefined) closeSync(curFd);
  }
}

/**
 * Inspects a path inside `home` for a permission-tightening change without following links or
 * reading content. Never adds any permission bit: directories mask with 0700, files with 0600.
 */
export function inspectMode(home: string, relPath: string, isDir: boolean, opts: ModeOptions = {}): ModeChange {
  const { fd, identity } = openModeTarget(home, relPath, isDir, opts);
  closeSync(fd);
  const from = identity.mode & 0o777;
  const to = from & (isDir ? 0o700 : 0o600);
  if ((to & ~from) !== 0) throw new Error("refusing to add permission bits");
  return { path: relPath, isDir, from, to, identity };
}

/**
 * Tightens permissions on the exact descriptors that matched the planned identities, verifies with
 * `verify`, and restores every changed descriptor in reverse order on any error, signal, or
 * unexpected finding. A file replaced or altered by someone else is left alone.
 */
export async function chmodVerified(home: string, changes: ModeChange[], verify: () => Promise<string[]>, opts: ModeOptions = {}): Promise<string[]> {
  const platform = opts.platform ?? process.platform;
  if (platform === "win32") return ["POSIX permissions are not supported on Windows"];
  const chmod = opts.fchmod ?? fchmodSync;

  return withSignals(async (signal) => {
    const opened: { change: ModeChange; fd: number }[] = [];
    const changed: { change: ModeChange; fd: number; after: ModeIdentity }[] = [];
    let problems: string[] = [];
    let currentPath: string | undefined;

    const matchesPath = (change: ModeChange, expected: ModeIdentity) => {
      const check = openModeTarget(home, change.path, change.isDir, opts);
      try {
        return sameModeIdentity(expected, check.identity);
      } finally {
        closeSync(check.fd);
      }
    };

    try {
      // Open and verify every target before modifying any mode.
      for (const change of changes) {
        currentPath = change.path;
        if ((change.to & ~change.from) !== 0) throw new Error("refusing to add permission bits");
        const { fd, identity } = openModeTarget(home, change.path, change.isDir, opts);
        if (!sameModeIdentity(change.identity, identity)) {
          closeSync(fd);
          throw new Error("changed meanwhile");
        }
        opened.push({ change, fd });
      }
      for (const item of opened) {
        currentPath = item.change.path;
        chmod(item.fd, item.change.to);
        const after = modeIdentity(fstatSync(item.fd));
        changed.push({ ...item, after });
        if ((after.mode & 0o777) !== item.change.to) throw new Error("mode did not change as expected");
      }
      currentPath = undefined;
      problems = await verify();
      const interrupted = signal();
      if (interrupted) problems = [interrupted, ...problems];
      if (!problems.length) {
        for (const item of changed) {
          currentPath = item.change.path;
          if (!sameModeIdentity(item.after, modeIdentity(fstatSync(item.fd))) || !matchesPath(item.change, item.after)) {
            throw new Error("changed meanwhile");
          }
        }
      }
    } catch (error) {
      const msg = clean((error as Error).message, 200);
      problems = [currentPath ? `${clean(currentPath, 300)}: ${msg}` : msg];
    }

    if (problems.length) {
      for (const item of changed.reverse()) {
        try {
          if (!sameModeIdentity(item.after, modeIdentity(fstatSync(item.fd))) || !matchesPath(item.change, item.after)) {
            throw new Error("changed meanwhile");
          }
          chmod(item.fd, item.change.from);
        } catch (error) {
          problems.push(`${clean(item.change.path, 300)} not restored: ${clean((error as Error).message, 200)}`);
        }
      }
    }

    for (const item of opened.reverse()) {
      try {
        closeSync(item.fd);
      } catch {
        // already closed or invalid descriptor
      }
    }
    return problems;
  });
}
