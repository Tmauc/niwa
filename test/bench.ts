// Time added by the gate, with the real registries: `bun test/bench.ts`. Client caches are empty in
// every run but the last column. npm is left out: it only talks to the gate in our tests.
import { tempDir } from "./helpers";
import { manifest, realGate, run } from "./real";

const RUNS = 3;
const JS = { "package.json": manifest(Object.fromEntries(["vite", "typescript", "eslint", "react-dom", "express", "prettier"].map((n) => [n, "*"]))) };
const PY = { "in.txt": "fastapi\npandas\nboto3\nsqlalchemy\n" };
const CASES: [string, string[], Record<string, string>][] = [
  ["pnpm install", ["pnpm", "install"], JS],
  ["bun install", ["bun", "install"], JS],
  ["uv pip install", ["uv", "pip", "install", "--only-binary", ":all:", "--target", "out", "-r", "in.txt"], PY],
];

const median = (n: number[]) => [...n].sort((a, b) => a - b)[n.length >> 1]!;
const time = async (command: string[], files: Record<string, string>, port?: number, home?: string) => {
  const r = await run(command, files, port, home);
  if (r.code !== 0) throw new Error(`${command.join(" ")}: ${r.text}`);
  return r.ms;
};

console.log(`median of ${RUNS} runs, ms\n| | direct | gate, first time | gate, already asked | client cache full, gate |\n| --- | --- | --- | --- | --- |`);
// One tool per process keeps a run short: bun test/bench.ts pnpm.
for (const [label, command, files] of CASES.filter(([l]) => !process.argv[2] || l.startsWith(process.argv[2]))) {
  const columns: number[][] = [[], [], [], []];
  for (let i = 0; i < RUNS; i++) {
    columns[0]!.push(await time(command, files));
    const gate = realGate();
    const home = tempDir();
    columns[1]!.push(await time(command, files, gate.port));
    columns[2]!.push(await time(command, files, gate.port, home));
    columns[3]!.push(await time(command, files, gate.port, home));
    gate.stop();
  }
  console.log(`| ${label} | ${columns.map((c) => `${median(c)} (${Math.min(...c)}-${Math.max(...c)})`).join(" | ")} |`);
}
console.log(`gate memory after the runs: ${Math.round(process.memoryUsage().rss / 1e6)} MB (all gates of this process)`);
process.exit(0);
