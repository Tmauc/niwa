import { describe, expect, test } from "bun:test";
import { parsePolicy, releaseAgeDays } from "../src/policy";
import { world } from "./helpers";

const list = { npm: { "@openai/codex": 1, "@anthropic-ai/claude-code*": 2, "@anthropic-ai/*": 5 } };

describe("a delay of their own for some packages", () => {
  test("exact name first, then the longest prefix, else the general delay", () => {
    const p = parsePolicy({ minReleaseAgeDaysFor: list });
    const days = (name: string) => releaseAgeDays(p, "npm", name);
    expect([days("@openai/codex"), days("@OpenAI/Codex"), days("@anthropic-ai/claude-code-linux-x64"), days("@anthropic-ai/sdk")]).toEqual([1, 1, 2, 5]);
    // Names that only look alike keep the general delay.
    expect([days("@openai/codex-evil"), days("codex"), days("@openai-x/codex"), releaseAgeDays(p, "PyPI", "@openai/codex")]).toEqual([7, 7, 7, 7]);
  });

  test("a vague or unsafe line is an error, not a guess", () => {
    for (const bad of [{ npm: { "opencode-*": 1 } }, { npm: { "*": 1 } }, { npm: { "@*": 1 } }, { npm: { "a b": 1 } }, { npm: { a: 0 } }, { npm: { a: "1" } }, { npm: { a: 1.5 } }, { npm: ["a"] }, { Npm: { a: 1 } }, []]) {
      expect(() => parsePolicy({ minReleaseAgeDaysFor: bad })).toThrow("minReleaseAgeDaysFor");
    }
  });

  test("through the gate: two days old passes for the listed package only, malware never does", async () => {
    using w = world({ minReleaseAgeDaysFor: { npm: { agent: 1 } } });
    for (const name of ["agent", "other"]) w.add(name, { "1.0.0": {}, "1.1.0": { days: 2 }, "1.2.0": { days: 0.5 } }, { latest: "1.2.0" });
    const latest = async (name: string) => ((await (await w.get(`/npm/${name}`)).json()) as { "dist-tags": { latest: string } })["dist-tags"].latest;
    expect([await latest("agent"), await latest("other")]).toEqual(["1.1.0", "1.0.0"]);
    // Edited while it runs: the next request already follows the new list.
    w.setPolicy({ minReleaseAgeDaysFor: { npm: { other: 1 } } });
    expect([await latest("agent"), await latest("other")]).toEqual(["1.0.0", "1.1.0"]);

    using m = world({ minReleaseAgeDaysFor: { npm: { agent: 1 } } });
    m.state.vulns.agent = [{ id: "MAL-2026-1", affected: [{ package: { ecosystem: "npm", name: "agent" }, versions: ["1.1.0"] }] }];
    m.add("agent", { "1.0.0": {}, "1.1.0": { days: 2 } }, { latest: "1.1.0" });
    expect(((await (await m.get("/npm/agent")).json()) as { "dist-tags": { latest: string } })["dist-tags"].latest).toBe("1.0.0");
  });
});
