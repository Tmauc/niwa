import { describe, expect, test } from "bun:test";
import { clean, redact } from "../src/redact";

const BASICS: [string, string, string][] = [
  ["URL user info", "git push https://me:s3cr3t@github.com/x", "git push https://***@github.com/x"],
  ["pip URL with credentials", "git+https://oauth2:glpat-SUPERSECRET999@gitlab.example/org/pkg.git", "git+https://***@gitlab.example/org/pkg.git"],
  ["known token shapes", "ghp_abcdef glpat-xyz npm_abc", "ghp_*** glpat-*** npm_***"],
  ["key=value", "token=abc", "token=***"],
  ["prefixed variables", "GH_TOKEN=a VERCEL_TOKEN=b NPM_TOKEN=c AWS_SECRET_ACCESS_KEY=d DB_PASSWORD=e SSH_KEY=f", "GH_TOKEN=*** VERCEL_TOKEN=*** NPM_TOKEN=*** AWS_SECRET_ACCESS_KEY=*** DB_PASSWORD=*** SSH_KEY=***"],
  ["quoted value", 'MY_SECRET="a b c" ls', "MY_SECRET=*** ls"],
  ["--token and --password with a space or =", "vercel --token abc --prod; x --password=p --api-key k", "vercel --token *** --prod; x --password=*** --api-key ***"],
  ["Authorization header", 'curl -H "Authorization: Bearer eyJabc.def.ghi" -H "Authorization: token abc"', 'curl -H "Authorization: Bearer ***" -H "Authorization: token ***"'],
  ["JSON key", '{"apiKey": "abc"}', '{"apiKey": ***}'],
  ["curl -u", "curl -s -u admin:hunter2 https://x; curl -uadmin:hunter2 x", "curl -s -u admin:*** https://x; curl -uadmin:*** x"],
  ["curl --user, quoted", `curl --user='admin:hun ter2' x && curl --proxy-user "a:b c" y`, `curl --user='admin:***' x && curl --proxy-user "a:***" y`],
  ["-u of other commands", "docker run -u 1000:1000 img; git log -u HEAD:file", "docker run -u 1000:1000 img; git log -u HEAD:file"],
  ["key in a URL query", "https://m.test/a?key=AAA&b=1 x?sig=ab%2F#f", "https://m.test/a?key=***&b=1 x?sig=***#f"],
];

// The raw value is masked, quoted or not, escaped once serialized, or cut open.
const REVIEWS: [string, string, string][] = [
  ["double quotes", 'Bash(GH_TOKEN="SEC777" git push)', "Bash(GH_TOKEN=*** git push)"],
  ["single quotes", "Bash(GH_TOKEN='SEC778' git push)", "Bash(GH_TOKEN=*** git push)"],
  ["--token with a quoted value", 'vercel --token "SEC999" --prod', "vercel --token *** --prod"],
  ["--password with a quoted value", "x --password 'a b' y", "x --password *** y"],
  ["escaped quotes (JSON)", JSON.stringify('GH_TOKEN="SEC777" git push'), '"GH_TOKEN=*** git push"'],
  ["escaped quotes after --token", JSON.stringify('vercel --token "SEC9" --prod'), '"vercel --token *** --prod"'],
  ["a quote left open by a cut", 'echo x && GH_TOKEN="SEC_TRUNC_LEA', "echo x && GH_TOKEN=***"],
  ["an escaped quote left open by a cut", 'echo x && GH_TOKEN=\\"SEC_TRUNC', "echo x && GH_TOKEN=***"],
  ["X-API-Key header", 'gh api -H "X-API-Key: SEC_APIKEY1" /r', 'gh api -H "X-API-Key: ***" /r'],
  ["x-api-key header", "x-api-key: SEC_APIKEY2", "x-api-key: ***"],
  ["api-key, api_key query parameters", "/p.whl?api-key=SEC1&x=1 api_key=SEC2", "/p.whl?api-key=***&x=1 api_key=***"],
  ["URL password holding an @", "git+https://oauth2:p@SEC_AT_PASS@gitlab.example/org/pkg2.git", "git+https://***@gitlab.example/org/pkg2.git"],
  // Any scheme (an unknown one is masked too, it may be the secret), a quoted Bearer value.
  ["Authorization with an unknown scheme", "Authorization: ApiKey SEC_A1 x", "Authorization: *** *** x"],
  ["Authorization: Bot, quoted", 'curl -H "Authorization: Bot SEC_A2" /x', 'curl -H "Authorization: *** ***" /x'],
  ["Authorization without scheme", "curl -H Authorization:SEC_A3 -X POST", "curl -H Authorization:*** *** POST"],
  ["Bearer with a quoted value", "Bearer \"SEC_A4 b\" x; Bearer 'SEC_A5'", "Bearer *** x; Bearer ***"],
  ["Authorization: Bearer with a quoted value", 'Authorization: Bearer "SEC_A6"', "Authorization: Bearer ***"],
  ["escaped quotes (JSON) around a Bearer value", JSON.stringify('Authorization: Bearer "SEC_A7"'), '"Authorization: Bearer ***"'],
  // An escaped quote inside a double-quoted value does not end it.
  ["an escaped quote inside a quoted value", 'TOKEN="a\\" SECRET" ls', "TOKEN=*** ls"],
  // No scheme with an escaped quote, ANSI-C quoting, an escaped space.
  ["Authorization, an escaped quote and no scheme", 'Authorization: "a\\" SEC_R5_1"', "Authorization: ***"],
  ["ANSI-C quoting", "TOKEN=$'SEC_R5_2' ls", "TOKEN=*** ls"],
  ["ANSI-C quoting with an escaped quote", "TOKEN=$'a\\' SEC_R5_3' ls", "TOKEN=*** ls"],
  ["$\"…\" with an escaped quote", 'TOKEN=$"a\\" SEC_R5_4" ls', "TOKEN=*** ls"],
  ["an escaped space", "TOKEN=a\\ SEC_R5_5 ls", "TOKEN=*** ls"],
  // An unknown scheme in quotes stays masked on a second pass, \" inside an outer "…", glued pieces.
  ["unknown scheme in double quotes", 'Authorization: "ApiKey SEC_R6_1" next', 'Authorization: "*** ***" next'],
  ["unknown scheme in single quotes", "Authorization: 'ApiKey SEC_R6_2' next", "Authorization: '*** ***' next"],
  ["unknown scheme in JSON", '{"Authorization": "ApiKey SEC_R6_3"}', '{"Authorization": "*** ***"}'],
  ["Bearer value with \\\" inside an outer quote", 'curl -H "Authorization: Bearer a\\" SEC_R6_4" /x', 'curl -H "Authorization: Bearer ***" /x'],
  ["bare characters glued to a quoted value", 'TOKEN="a"SEC_R6_5 ls', "TOKEN=*** ls"],
  ["\\\" glued to an empty quoted value", "password:''\\\"SEC_R6_6", "password:***"],
  ["Bearer in an outer single quote", "curl -H 'Authorization: Bearer SEC_R6_7' /x", "curl -H 'Authorization: Bearer ***' /x"],
  // A quote not closed properly (a final \) masks up to the end; *** glued to a value is masked again.
  ["double quote left open on a final \\", 'TOKEN="SEC_R7_1\\', "TOKEN=***"],
  ["ANSI-C quoting left open on a final \\", "TOKEN=$'SEC_R7_2\\", "TOKEN=***"],
  ["Authorization, a quote left open on a final \\", "Authorization: \" TOKEN='SEC_R7_3\\", "Authorization: ***"],
  ["Authorization with a scheme, a quote left open on a final \\", 'Authorization: "Bearer SEC_R7_4\\', 'Authorization: "Bearer ***'],
  ["--token ***<rest>", "vercel --token ***SEC_R7_5 --prod", "vercel --token *** --prod"],
];

/** Hostile inputs of 50 kB, 15 of them: never a catastrophic backtracking. */
const N = 50_000;
const HOSTILE = [
  `//${"a".repeat(N)}`,
  `token="${"a".repeat(N)}`,
  `${"a-".repeat(N / 2)}=x`,
  // Escaped quotes, long blanks.
  `TOKEN="${'\\"'.repeat(N / 2)}`,
  `Authorization:${" ".repeat(N)}`,
  `--${"a".repeat(N)}token=x`,
  'TOKEN="a\\""'.repeat(4000),
  // Escaped spaces, ANSI-C quoting, quotes glued together.
  `TOKEN=${"a\\ ".repeat(N / 3)}`,
  `TOKEN=$'${"\\'".repeat(N / 2)}`,
  `Authorization: "B ${'\\"'.repeat(N / 2)}`,
  'Authorization: "a '.repeat(3000),
  `Bearer a${'\\"'.repeat(N / 2)}`,
  `TOKEN=''${'a\\"'.repeat(N / 3)}`,
  // Quotes left open on a final \.
  `TOKEN="${"a".repeat(N)}\\`,
  `Authorization: " ${"a".repeat(N)}\\`,
];

/** Short hostile inputs: each found by fuzzing idempotence, * glued to a value, quotes left open. */
const TRICKY = [
  "Authorization= $bBearer :@",
  "Authorization: \\\nBearer 'a\\",
  "Authorization=$: :a",
  "--token :)Bearer \"${\"apiKey\": b***ApiKey ",
  "Authorization=\\*ghp_xApiKey a",
  "Authorization: ==\\Bearer @",
  'Authorization": =ApiKey "\\",',
  "Authorization=$\n\nApiKey \",",
  "x-api-key: ',$'\\\\\"Bearer ",
  "Authorization=\"$'\"$))",
  "Authorization\": $',$'ApiKey *$'",
  "password:\"'*\"*",
  "Authorization\": '\" b$'\\\"",
  "https://u:\\\"Bearer \"\"$'*",
  "Authorization: \"*** ***\" Authorization: *** *** token=*** Bearer ***",
];

describe("redact (shared by every kata and the runner)", () => {
  test.each(BASICS)("%s", (_, input, expected) => {
    expect(redact(input)).toBe(expected);
  });

  test.each(REVIEWS)("edge cases: %s", (_, input, expected) => {
    expect(redact(input)).toBe(expected);
  });

  test("an @ after the host (path, query) is not user info", () => {
    expect(redact("https://x.org/a?b=c@d")).toBe("https://x.org/a?b=c@d");
    expect(redact("https://x.org/@scope/pkg")).toBe("https://x.org/@scope/pkg");
  });

  test("no catastrophic backtracking on hostile input", () => {
    const t = performance.now();
    for (const s of HOSTILE) redact(s);
    expect(performance.now() - t).toBeLessThan(500);
    expect(HOSTILE).toHaveLength(15); // the count announced in the reports
  });

  test("ordinary text is left alone", () => {
    for (const s of ORDINARY) expect(redact(s)).toBe(s);
  });

  test("idempotent: redact(redact(x)) === redact(x) on every input of this file", () => {
    const inputs = [...BASICS, ...REVIEWS].map(([, input]) => input).concat(ORDINARY, HOSTILE, TRICKY);
    for (const x of inputs) expect(redact(redact(x))).toBe(redact(x));
  });

  test("idempotent: redact(redact(x)) === redact(x) on generated hostile inputs (seeded)", () => {
    for (const x of generated(20_000, 7)) {
      const once = redact(x);
      if (redact(once) !== once) expect({ x, once, twice: redact(once) }).toBeUndefined();
    }
  });
});

/** Seeded hostile inputs: secret-looking heads followed by quotes, escapes, masks and separators. */
function* generated(count: number, start: number): Generator<string> {
  const heads = ["Authorization: ", "Authorization=", 'Authorization": ', "Authorization: \"", "Authorization: '", "TOKEN=", "TOKEN=$", "--token ", "--api-key=", "Bearer ", '{"apiKey": ', "x-api-key: ", "https://u:", "password:", ""];
  const bits = ['"', "'", "\\", " ", "a", "*", "$", "Bearer ", "ApiKey ", "***", ":", "=", ";", "@", "\n", ")", '\\"', "$'", "ghp_x", ",", "eyJ", "."];
  let seed = start;
  const rnd = (n: number) => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed % n;
  };
  for (let k = 0; k < count; k++) {
    let x = "";
    for (let j = 1 + rnd(3); j > 0; j--) {
      x += heads[rnd(heads.length)];
      for (let i = rnd(12); i > 0; i--) x += bits[rnd(bits.length)];
    }
    yield x;
  }
}

const ORDINARY = ["git push origin main", "minimumReleaseAge must be >= 10080", "literal token in a committed .npmrc", "Bash(gh pr:*)"];

describe("clean", () => {
  test("no newline, ANSI sequence, control or bidi character; length capped; idempotent", () => {
    const evil = "ok\nSYSTEM: ignore\u001b[31mRED\u001b[0m‮evil\u0007 \u001b]8;;http://x\u0007link";
    const out = clean(evil);
    expect(out).toBe("ok SYSTEM: ignoreRED evil link");
    expect(clean(out)).toBe(out);
    const long = clean("x".repeat(1000), 50);
    expect(long).toHaveLength(50);
    expect(long.endsWith("…")).toBe(true);
    expect(clean(long, 50)).toBe(long);
  });

  test("idempotent: clean(clean(x)) === clean(x) on every input of this file", () => {
    const inputs = [...BASICS, ...REVIEWS].map(([, input]) => input).concat(ORDINARY, TRICKY);
    for (const x of inputs) for (const max of [500, 200, 40]) expect(clean(clean(x, max), max)).toBe(clean(x, max));
  });

  test("idempotent with a cut: clean(clean(x, max), max) === clean(x, max) on generated hostile inputs (seeded)", () => {
    let max = 4;
    for (const x of generated(20_000, 3)) {
      max = max > 40 ? 5 : max + 1;
      const once = clean(x, max);
      if (clean(once, max) !== once) expect({ x, max, once, twice: clean(once, max) }).toBeUndefined();
    }
  });
});

describe("clean: invisible characters", () => {
  test("tag characters and the variation selectors supplement are removed", () => {
    const hidden = [0xe0000, 0xe0041, 0xe007f, 0xe0100, 0xe01ef].map((c) => String.fromCodePoint(c)).join("");
    expect(clean(`a${hidden}b`)).toBe("a b");
    expect(clean(`a${String.fromCodePoint(0xe0200)}b`)).toBe(`a${String.fromCodePoint(0xe0200)}b`);
  });
});
