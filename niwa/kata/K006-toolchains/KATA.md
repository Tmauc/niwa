# K006 · Toolchains

**Why:** a runtime past its end of life gets no security fix any more, and nothing says so on the machine; a second copy hidden on the PATH keeps running from cron or an editor long after the first was updated; a PATH folder another account can write, or an entry that means "the current folder", lets someone else choose what `git` or `node` runs.

**Target:** the machine. Folder names, version files and access rights, read-only, offline, without root or administrator permissions. **niwa never executes a runtime it finds**, not even `--version`.

**Parameters** (`kata.K006`):

| Parameter | Default | Effect |
|---|---|---|
| `maxTableAgeDays` | `180` | age after which the end-of-life table shipped with niwa is reported (`EOL-TABLE`) |

**Rules:**

| Rule | Severity | Checked by |
|---|---|---|
| `EOL` | medium | an installed node, deno, python, ruby, go, rust, java, php, dotnet, pnpm or yarn whose cycle is past its end in `eol.json` (`path` = the install, `id` = `product@cycle`). Rust and Deno end a version at each release: reported 180 days after |
| `EOL-TABLE` | medium | `eol.json` is older than `maxTableAgeDays`: its silence no longer proves anything |
| `UNREAD` | low | (Windows) PATH folders whose access rules could not be read, in one finding (`id` = `path-rules`); runtimes whose version no file gives, or whose cycle the table does not have (`id` = their names): not compared, so not reported as fine |
| `SHADOWED` | low | a second copy of node, bun, deno, python, ruby, go, rust, java, php, dotnet, pnpm or yarn behind the one that runs (`path` = the hidden copy). Links to one file, the shim of a version manager with the version it chose, and copies that come with the system count for nothing |
| `WRITABLE` | high | a PATH folder, or the file of a known tool in it, that another account can write or replace, directly or through a parent folder; for a missing folder, that another account can create (Linux, macOS). Groups that hold only the user, `root`, and macOS `admin` and `wheel` are not other accounts. Windows: access rules of each PATH folder granting file creation to Everyone, Users, Authenticated Users, Interactive or another account; low when they cannot be read |
| `RELATIVE-PATH` | high | an empty or relative entry in PATH (`id` = the entry). Windows ignores empty entries |

**Where versions are read:** mise, asdf, Volta, nvm, nvm-windows, fnm, n, pnpm, pyenv, uv, rbenv, RVM, SDKMAN, rustup, Homebrew, Scoop, `/usr/local/go`, `/usr/lib/jvm`, `/Library/Java`, `Python.framework`, .NET shared runtimes, the Windows installers of Python, Ruby, Go, Java and Node.js (registry); then the files next to what the PATH finds (`node_version.h`, `VERSION`, `release`, `package.json`, `python3.12`).

**Check:** `niwa check K006`.

**Apply:** by hand: install a supported version with the manager named in the path, move the projects that pin the old one, uninstall it (`mise uninstall node@18`, `nvm uninstall 18`, `brew uninstall python@3.9`…).

**Refreshing the table** (maintainers, needs the network): copy the `cycle` and `eol` of each `https://endoflife.date/api/<product>.json` (`nodejs`, `bun`, `deno`, `python`, `ruby`, `go`, `rust`, `eclipse-temurin` for Java, `php`, `dotnet`, `pnpm`, `yarn`) into `eol.json`, and the day in `fetched`:

```sh
curl -s https://endoflife.date/api/nodejs.json | jq -c 'map({(.cycle): .eol}) | add'
```

**Limits:** the PATH is the one niwa runs with: from cron or a service it is shorter than in a terminal. Runtimes the distribution (Linux `/usr`) or Apple installs are not compared, since the system's own updates maintain them (see K007); NodeSource's package is, other third-party repositories are not. Containers, project virtual environments and copies outside the PATH and the folders above are not seen. Java follows the Eclipse Temurin dates, commercial support may last longer. Under WSL the Windows part of the PATH (`/mnt/c/…`) is left out: its mode bits mean nothing. On Windows, only the rights on the PATH folders themselves are checked, not on their parents nor on missing ones. macOS and Windows: tested on fixtures only, never run on a real machine yet.
