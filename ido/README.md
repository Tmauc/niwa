# ido

*ido* (井戸, "the well") collects **facts** about the exact package versions locked in your repositories: known
advisories and malware, publication date, deprecation, withdrawal, newer majors. It writes them in one JSON file.

It never judges: no "forbidden", no severity of its own. [niwa](https://github.com/Tmauc/niwa) (kata K013) reads the
file offline and applies the rules. ido is the only one of the two that opens a connection.

Zero runtime dependency, Bun 1.3.10 and TypeScript.

## The suite

Four small tools, each useful alone. No runtime dependency, no account, no service.

| Tool | What it does |
| --- | --- |
| [niwa](https://github.com/Tmauc/niwa) (庭, the garden) | checks a machine, its coding agents and its repositories, offline, and says what drifts |
| **ido** (井戸, the well) | collects facts about the exact package versions you lock; the only one that asks the network about them |
| [mon](https://github.com/Tmauc/mon) (門, the gate) | refuses bad packages and dangerous agent commands before they run |
| [teire](https://github.com/Tmauc/teire) (手入れ, the upkeep) | fixes what can be proven, and proposes it as a draft pull request |

## Use

```sh
bun install --frozen-lockfile                   # only the type checker and types
./ido collect --path ~/dev/app --path ~/dev/org # repositories, or folders holding some (6 levels deep)
./ido collect --github acme                     # repositories of a user or organisation, without a clone
./ido collect --github acme --settings          # also read GitHub repository security settings (read-only GET)
./ido collect --editors                         # also download public malicious and deprecated VS Code extension lists
./ido show 'npm|lodash|4.17.21'                 # what the last collection says of one package
```

Always go through the launcher (`./ido`, `ido.cmd`, `ido.ps1`): it keeps Bun from loading the `bunfig.toml` or `.env`
of the folder it is called from.

`--github` runs `gh api`, with `GH_TOKEN` when it is set, else with gh's own login. Archived repositories are skipped.
Of a fork, only what its owner changed is kept: the default branch and the last 20 branches they pushed (for an organisation, anyone pushed) are compared with the
original project, and a package already locked there is left out. `forks` lists where each branch started, for niwa.
A user's private repositories are listed only when the token is theirs.

| Exit code | Meaning |
|---|---|
| 0 | complete facts |
| 1 | `show`: key not found |
| 2 | wrong command line or config |
| 3 | incomplete facts: the file is written, with `complete: false` and the list of errors |

### Config

Optional: `~/.config/ido/config.json` (`$XDG_CONFIG_HOME`), or `--config <file>`.

```json
{
  "paths": ["~/dev/repos"],
  "github": ["acme"],
  "private": ["@acme/*", "acme-*"]
}
```

`--path` and `--github` replace the sources of the config. `private` always applies: names, any case, `*` for any text. `--editors` works alone or combined with `--path` / `--github`, and adds `editorExtensions` to the facts (without the flag, no request is sent and the field is omitted). `--settings` requires `--github` (CLI or config), sends read-only `GET` requests only, and adds `githubSettings` to the facts (without the flag, no request is sent and the field is omitted).

### Files

| File | Content |
|---|---|
| `~/.local/state/ido/facts.json` (`$XDG_STATE_HOME`, or `--out`) | the facts, mode 0600, replaced in one step |
| `~/.cache/ido/` (`$XDG_CACHE_HOME`) | registry documents for 24 hours, advisory texts until they are modified |

Which advisories affect a version is asked again at every run, never cached.

## What is read

| Lockfile | Direct dependencies |
|---|---|
| `pnpm-lock.yaml` 6 and 9, several documents included | yes |
| `bun.lock` 0 and 1 | yes |
| `package-lock.json`, `npm-shrinkwrap.json` 2 and 3 | yes |
| `yarn.lock` 1 | from `package.json` and its workspaces |
| `yarn.lock` 2 and later | yes |
| `uv.lock`, `Cargo.lock`, `go.mod` (with `go.sum` before Go 1.17), `Gemfile.lock`, `packages.lock.json`, `pubspec.lock` | yes |
| `poetry.lock`, `composer.lock` | from `pyproject.toml`, `composer.json` |
| `requirements*.txt` pinned with `==`, `go.sum` alone | unknown (`directKnown: false`) |

Workspace, link, file and git entries are left out: they are not versions of a registry. An alias is listed under the
real package. Any other file that looks like a lockfile is an error, never a silence.

| Ecosystem | Advisories | Published | Deprecated | Withdrawn | Newer majors | Changes | Source |
|---|---|---|---|---|---|---|---|
| npm | OSV | yes | yes | yes | yes | yes | registry.npmjs.org |
| PyPI | OSV | yes | - | yanked or removed | yes | - | pypi.org |
| crates.io | OSV | yes | - | yanked | yes | - | index.crates.io |
| RubyGems | OSV | yes | - | yes | yes | - | rubygems.org |
| Packagist | OSV | yes | abandoned | yes | yes | - | repo.packagist.org |
| NuGet | OSV | yes, unless unlisted | yes | unlisted | yes | - | api.nuget.org |
| Pub | OSV | yes | discontinued | retracted | yes | - | pub.dev |
| Go | OSV | - | - | - | - | - | none, see below |

`-` is listed in `unsupported` for each package (including `withdrawn` for Go). `changes` (Amendment 4) is omitted when not computed for an ecosystem, and `null` when it could not be determined for a version (for example, an unpublished version, a non-semver version, a missing/forged timestamp, or a packument with more than 25,000 versions).

For npm, `changes` is computed from the packument already downloaded, comparing each version against the highest earlier semver version published before it (never by date alone, so backports do not lie): newly added `preinstall`/`install`/`postinstall`/`gypfile` hooks after at least 3 hook-free semver versions, loss of `dist.attestations` or `_npmUser.trustedPublisher`, newly added `dependencies`/`optionalDependencies` (direct git/URL specs are flagged without fetching; non-private, different-scope registry deps are checked with bounded, cached requests — at most 20 per package and 200 per run — for creation age and shared scope/repo/publisher/maintainer), days since the previous version, and whether the publisher (excluding CI/bot identities) was never seen before. Ideas inspired by [GuardDog](https://github.com/DataDog/guarddog) (Apache-2.0); no code or rule was copied.

An advisory is `malware` when its id or an alias starts with `MAL-`, or when it carries CWE-506 (embedded malicious
code) or one of its children: the hijacked `ua-parser-js` 0.7.29 has only the latter.

## Privacy

What leaves the machine: package names and versions, to OSV and to the package's own registry, with the User-Agent
`ido`. No repository name, no path, no address.

With `--editors`, ido downloads the whole public VS Code control list (`main.vscode-cdn.net/extensions/marketplace.json`)
and OSV's `VSCode` export (`osv-vulnerabilities.storage.googleapis.com/VSCode/all.zip`). It never reads installed
extensions and never sends an extension name. Both lists are cached for 24 hours; the ZIP is read strictly from its
central directory (stored and deflate entries only, bounded sizes and CRC-32 checks).

With `--github <owner> --settings`, ido sends read-only `GET` requests through `gh api` for branch protection and
rulesets, Actions permissions, security & analysis flags, Dependabot alerts, automated security fixes (Dependabot
security updates; `paused: true` counts as `false`), private vulnerability reporting (public
repos only), deploy keys, webhooks, and collaborators (archived repositories and forks keep their metadata only and
are not queried further). Deploy key material, webhook paths/queries/userinfo/secrets, and collaborator email addresses
are **never** stored. A field the token may not read (`403` or `404` meaning "no right") goes in `unreadable` and sets
`githubSettings.complete` to `false` (exit 3), never assumed clean: classic branch protection `404` is treated as
unprotected only when GitHub answers `"Branch not protected"`, `vulnerability-alerts` `404` is treated as disabled
only when GitHub answers `"Vulnerability alerts are disabled."`, and `automated-security-fixes` `404` is treated as
unreadable (GitHub also uses `404` when permission is missing). Fine-grained PAT permissions for a complete reading:
**Metadata** (read), **Administration** (read), and **Webhooks** (read).

A name **never** leaves, at any version, when at least one lockfile takes it from a registry that is not the public
one, when `private` matches it, or, for Go, when `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB` does. pnpm and Yarn 2+ do not write the registry in the lockfile, so
ido also reads `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pnpm-workspace.yaml` and `bunfig.toml` from the repository root down to the lockfile's folder, plus `.cargo/config.toml` and `.cargo/config` for Cargo.

ido also reads **only** scope, registry, index and mirror declarations from your own `~/.npmrc` (or `$NPM_CONFIG_USERCONFIG`), `pip.conf` (`$PIP_CONFIG_FILE`, `$XDG_CONFIG_HOME/pip/pip.conf`, `~/.pip/pip.conf`), `uv.toml` (`$XDG_CONFIG_HOME/uv/uv.toml`), and `~/.cargo/config.toml` / `config` (`$CARGO_HOME`), line by line: token, auth and password lines are never parsed, kept, printed or put in an error. When one of these files declares a non-public default registry, nothing of that ecosystem is sent unless the lockfile proves a public origin.

## Failures

A network failure can never look like "nothing found". A 429, a 5xx, a timeout or a truncated answer is tried 3 more
times. Then the package, the registry or OSV is listed in `errors`, `complete` is false for every repository
concerned and for the whole file, and ido exits 3. A package its public registry does not know is an error too.
After 5 failures in a row, a registry is left alone and the remaining packages are counted in one error.

## Limits

- **Go has no publication date.** The time given by proxy.golang.org is the one of the commit, chosen by its author: a
  backdated release would pass for an old one. ido prefers `null`. Retracted versions are not detected.
- **An advisory exists once someone published it.** A package hijacked an hour ago has none. Its publication date is
  then the useful fact.
- **Severity** is the one of the advisory's database, else computed from a CVSS 3 vector. With only CVSS 2 or 4, it is `null`.
- **The same flaw can appear twice** (`GHSA-...` and `PYSEC-...` or `RUSTSEC-...`): ido lists what OSV answers. `aliases` tells them apart.
- **`fixed`** and `newer` compare versions with one function for every ecosystem. PEP 440 epochs and local versions are ignored.
- **A major is the first number.** For `0.x`, a breaking `0.y` is not reported as newer.
- **Not supported, reported as errors:** package-lock version 1, pnpm 5 and 13 lockfiles, `bun.lockb`, `Pipfile.lock`,
  `pdm.lock`, `pylock.toml`, `deno.lock`: their packages could be looked up. `requirements*.txt` lines without `==` are errors as well.
- **No source at all, listed as `unchecked`:** CocoaPods, Terraform, Nix, Swift, Gradle, and any other `*.lock`. The repository stays complete.
- **A manifest without lockfile is not reported**: it locks nothing.
- **Git, tarball URL and external local file dependencies are not checked**, but each lockfile lists them in `unchecked` as `name (kind)` without any URL or token.
- **Test fixtures count**: every committed lockfile is read, outside `node_modules`.
- **Bun's TOML parser** (1.3.10) refuses bare dates and some escapes: such a file is an error.
- `commit` is `null` when a file ido read differs from the commit. On Windows, a checkout that converts line ends differs.
- Run for real on Linux only. macOS and Windows use the same code, but the launchers for Windows were never run.

## Development

```sh
bun run check   # types, then tests (local servers only, no network)
```

`src/lockfiles/` holds the parsers, `src/changes.ts` the npm metadata-diff logic, `src/osv.ts` and `src/registries.ts` the network answers, `src/sources.ts` the
folders and GitHub, `src/collect.ts` the whole. The file format is the contract shared with niwa (`src/types.ts`). `test/incidents.test.ts` holds fabricated fixtures for real supply-chain incident families and an explicit list of incidents not caught by metadata diffs.

## License

[MIT](LICENSE)
