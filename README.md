# niwa

[![A golden folding screen painted in ink: a pine, a well, a stone path and a gate. Text: Your agents write code. niwa keeps the house.](.github/banner.jpg)](https://niwa.mauc.ai)

**[niwa.mauc.ai](https://niwa.mauc.ai)** · [Documentation](https://niwa.mauc.ai/docs/) · [Documentation en français](https://niwa.mauc.ai/fr/docs/)

**Niwa** (庭, the garden) keeps a development machine, its coding agents and its repositories tidy. Four small tools that work
together:

| Tool | What it does | Network |
| --- | --- | --- |
| [niwa](niwa/README.md) (庭, the garden) | checks a machine, its coding agents (Claude Code, Codex, Antigravity) and its repositories, and says what drifts | never |
| [ido](ido/README.md) (井戸, the well) | collects facts about the exact package versions you lock and your GitHub settings, for niwa | reads registries, advisories and GitHub |
| [mon](mon/README.md) (門, the gate) | refuses bad packages and dangerous agent commands before they run | a local relay to the registries |
| [teire](teire/README.md) (手入れ, the upkeep) | fixes what can be proven, proposes it as a draft pull request, and writes the daily report | GitHub and registries |

No runtime dependency, no account, no service. macOS, Linux and Windows; some parts are for one system only, each README says which.

## Install

[Bun](https://bun.sh) (the version of `.bun-version`) and git are enough.

```bash
git clone https://github.com/Tmauc/niwa.git && cd niwa
bun install --frozen-lockfile   # types and the type checker only
./niwa/niwa check               # this machine, without any configuration
```

To call them from anywhere, link the launchers in a folder of your `PATH`:

```bash
mkdir -p ~/.local/bin
for t in niwa ido mon teire; do ln -s "$PWD/$t/$t" ~/.local/bin/; done
```

On Windows, use `niwa\niwa.cmd`, `ido\ido.cmd`, `mon\mon.cmd` and `teire\teire.cmd`. Always go through a launcher: it keeps Bun
from loading the settings of the folder it is called from.

## Together

```bash
./ido/ido collect --github <you> --settings   # facts, over the network
./niwa/niwa check --save                      # rules, offline, on these facts
./teire/teire daily --github                  # both, then a report of what changed
```

The four stay separate programs on purpose: niwa reads your secrets' surroundings and never opens a connection, ido opens
connections and never judges, and only teire can propose a change. They share one file, the facts that ido writes and niwa
reads ([its types](ido/src/types.ts)); [a test](test/together.test.ts) runs one after the other.

## Development

```bash
bun run check                   # types, then every test
bun test --timeout 60000 ido/   # one tool
```

## License

[MIT](LICENSE)
