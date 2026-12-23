import { createHash } from 'node:crypto'
import {
  accessSync,
  chmodSync,
  constants,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { defineWorkflow, pullRequest, push, report, setup } from '@tanstack-source/ci'

const BUN_EGRESS = [
  'github.com',
  'release-assets.githubusercontent.com',
  'objects.githubusercontent.com',
  'registry.npmjs.org',
]

const GITLEAKS_VERSION = '8.30.1'
const GITLEAKS_SHA256: Record<string, string> = {
  'linux-x64': '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb',
  'linux-arm64': 'e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080',
  'darwin-x64': 'dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709',
  'darwin-arm64': 'b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5',
}

const setupGitleaks = {
  name: `Set up gitleaks ${GITLEAKS_VERSION}`,
  async do(ctx: {
    sh: {
      (strings: TemplateStringsArray, ...values: unknown[]): Promise<{ stdout: string; stderr: string }>
      nothrow: (
        strings: TemplateStringsArray,
        ...values: unknown[]
      ) => Promise<{ code: number; stdout: string; stderr: string }>
    }
    addPath: (dir: string) => void
  }) {
    const existing = await ctx.sh.nothrow`command -v gitleaks`
    if (existing.code === 0) return

    const os = process.platform === 'linux' ? 'linux' : process.platform === 'darwin' ? 'darwin' : null
    const arch = process.arch === 'x64' ? 'x64' : process.arch === 'arm64' ? 'arm64' : null
    if (!os || !arch) throw new Error(`Unsupported platform for gitleaks: ${process.platform}/${process.arch}`)

    const key = `${os}-${arch}`
    const expectedSha = GITLEAKS_SHA256[key]
    if (!expectedSha) throw new Error(`Missing pinned SHA-256 for gitleaks ${key}`)

    const cacheDir = join(homedir(), '.cache', 'niwa-ci-tools', `gitleaks-${GITLEAKS_VERSION}-${key}`)
    const binPath = join(cacheDir, 'gitleaks')
    if (existsSync(binPath)) {
      ctx.addPath(cacheDir)
      return
    }

    const archive = `gitleaks_${GITLEAKS_VERSION}_${os}_${arch}.tar.gz`
    const url = `https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${archive}`
    const res = await fetch(url)
    if (!res.ok) throw new Error(`Failed to download ${url}: HTTP ${res.status}`)

    const bytes = Buffer.from(await res.arrayBuffer())
    const actualSha = createHash('sha256').update(bytes).digest('hex')
    if (actualSha !== expectedSha) {
      throw new Error(`SHA-256 mismatch for ${archive}: expected ${expectedSha}, got ${actualSha}`)
    }

    const work = mkdtempSync(join(tmpdir(), 'gitleaks-install-'))
    try {
      const tgz = join(work, archive)
      writeFileSync(tgz, bytes)
      mkdirSync(cacheDir, { recursive: true })
      await ctx.sh`tar -xzf ${tgz} -C ${cacheDir} gitleaks`
      await ctx.sh`chmod 755 ${binPath}`
      ctx.addPath(cacheDir)
    } finally {
      rmSync(work, { recursive: true, force: true })
    }
  },
}

const installDeps = {
  name: 'Install dependencies',
  run: 'bun install --frozen-lockfile',
}

export default defineWorkflow('ci', {
  on: [push({ branches: ['main'] }), pullRequest()],
  cancelOlderRuns: true,
})
  .job('hygiene', {
    inputs: [
      'niwa/**',
      'ido/**',
      'mon/**',
      'teire/**',
      'test/**',
      'package.json',
      'tsconfig.json',
      'bun.lock',
      'bunfig.toml',
      '.bun-version',
      '.gitleaks.toml',
      '.gitattributes',
      '.gitignore',
      '.github/**',
      '.source/**',
      'AGENTS.md',
      'README.md',
      'LICENSE',
    ],
    steps: [
      {
        name: 'Check POSIX launcher syntax and permissions',
        run: 'for t in niwa ido mon teire; do test -x ./$t/$t && sh -n ./$t/$t || exit 1; done',
      },
      {
        name: 'Verify supply-chain pins, catalog integrity, and repo hygiene',
        async do(ctx) {
          const root = ctx.workspace
          const errors: string[] = []

          // 1. Launcher must stay LF-only (CRLF breaks #!/bin/sh on Linux).
          for (const tool of ['niwa', 'ido', 'mon', 'teire']) {
            if (readFileSync(join(root, tool, tool), 'utf8').includes('\r')) errors.push(`${tool} launcher contains CRLF line endings`)
            try {
              accessSync(join(root, tool, tool), constants.X_OK)
            } catch {
              errors.push(`${tool} launcher is not executable (+x)`)
            }
          }

          // 2. Bun version alignment across .bun-version and package.json.
          const bunVersion = readFileSync(join(root, '.bun-version'), 'utf8').trim()
          const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as {
            packageManager?: string
            engines?: { bun?: string }
            devEngines?: { packageManager?: { name?: string; version?: string; onFail?: string } }
          }
          if (!/^\d+\.\d+\.\d+$/.test(bunVersion)) {
            errors.push(`.bun-version must be an exact semver, got: ${JSON.stringify(bunVersion)}`)
          }
          if (pkg.packageManager !== `bun@${bunVersion}`) {
            errors.push(`packageManager (${pkg.packageManager}) does not match .bun-version (bun@${bunVersion})`)
          }
          if (pkg.engines?.bun !== bunVersion) {
            errors.push(`engines.bun (${pkg.engines?.bun}) does not match .bun-version (${bunVersion})`)
          }
          if (
            pkg.devEngines?.packageManager?.name !== 'bun' ||
            pkg.devEngines?.packageManager?.version !== bunVersion ||
            pkg.devEngines?.packageManager?.onFail !== 'error'
          ) {
            errors.push(
              `devEngines.packageManager must pin bun ${bunVersion} with onFail: "error"`,
            )
          }

          // 3. Hardened bunfig.toml & Bun-only text lockfile.
          const bunfig = readFileSync(join(root, 'bunfig.toml'), 'utf8')
          const ageMatch = /^\s*minimumReleaseAge\s*=\s*(\d+)/m.exec(bunfig)
          if (!ageMatch || Number(ageMatch[1]) < 604800) {
            errors.push('bunfig.toml must set minimumReleaseAge >= 604800 (7 days)')
          }
          if (!/^\s*ignoreScripts\s*=\s*true\b/m.test(bunfig)) {
            errors.push('bunfig.toml must set ignoreScripts = true')
          }
          if (!existsSync(join(root, 'bun.lock'))) errors.push('bun.lock is missing')
          for (const foreign of ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'npm-shrinkwrap.json', 'bun.lockb']) {
            if (existsSync(join(root, foreign))) errors.push(`foreign lockfile present: ${foreign}`)
          }

          // 4. tsconfig.json must exclude .source.
          const tsconfig = JSON.parse(readFileSync(join(root, 'tsconfig.json'), 'utf8')) as { exclude?: string[] }
          if (!Array.isArray(tsconfig.exclude) || !tsconfig.exclude.some((e) => e === '.source' || e === '.source/**')) {
            errors.push('tsconfig.json must exclude .source')
          }

          // 5. Dependabot bun ecosystem + >= 7-day cooldown.
          const dependabotPath = join(root, '.github', 'dependabot.yml')
          if (!existsSync(dependabotPath)) {
            errors.push('.github/dependabot.yml is missing')
          } else {
            const dep = readFileSync(dependabotPath, 'utf8')
            if (!/package-ecosystem:\s*["']?bun\b/.test(dep)) {
              errors.push('.github/dependabot.yml must watch the bun ecosystem')
            }
            const cd = /default-days:\s*(\d+)/.exec(dep)
            if (!cd || Number(cd[1]) < 7) {
              errors.push('.github/dependabot.yml must set cooldown.default-days >= 7')
            }
          }

          // 6. Kata catalog structural integrity.
          const kataDir = join(root, 'niwa', 'kata')
          const kataDirs = readdirSync(kataDir, { withFileTypes: true })
            .filter((d) => d.isDirectory())
            .map((d) => d.name)
            .sort()
          if (kataDirs.length === 0) errors.push('no kata directories found')
          for (const dir of kataDirs) {
            const full = join(kataDir, dir)
            const metaPath = join(full, 'kata.json')
            if (!existsSync(metaPath)) {
              errors.push(`niwa/kata/${dir}/kata.json is missing`)
              continue
            }
            const meta = JSON.parse(readFileSync(metaPath, 'utf8')) as { id?: string; check?: string }
            if (!meta.id || !meta.check) errors.push(`niwa/kata/${dir}/kata.json missing id or check`)
            else if (!existsSync(join(full, meta.check))) errors.push(`niwa/kata/${dir}/${meta.check} is missing`)
            if (!existsSync(join(full, 'KATA.md'))) errors.push(`niwa/kata/${dir}/KATA.md is missing`)
          }

          // 7. No tracked .env files (except templates) and no hidden/bidi Unicode outside test fixtures.
          const { stdout: trackedRaw } = await ctx.sh`git ls-files -z`
          const tracked = trackedRaw.split('\0').filter(Boolean)
          const templateSuffixes = ['.example', '.sample', '.template', '.dist', '.defaults']
          const hiddenRe = /[\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu
          const emojiZwjRe = /(\p{Extended_Pictographic}[\u{1F3FB}-\u{1F3FF}\uFE0F]?)\u200D(?=\p{Extended_Pictographic})/gu

          for (const rel of tracked) {
            const base = basename(rel).toLowerCase()
            if (/^\.env(?:[.\-_].*|rc)?$/i.test(base) && !templateSuffixes.some((s) => base.endsWith(s))) {
              errors.push(`tracked env file: ${rel}`)
            }
            if (/^(?:[a-z]+\/)?test\//.test(rel)) continue
            const content = readFileSync(join(root, rel), 'utf8')
              .replace(/^\uFEFF/, '')
              .replace(emojiZwjRe, '$1')
            if (hiddenRe.test(content)) {
              errors.push(`hidden or bidi Unicode character found in ${rel}`)
            }
            hiddenRe.lastIndex = 0
          }

          if (errors.length > 0) {
            throw new Error(`Repository hygiene checks failed:\n- ${errors.join('\n- ')}`)
          }
        },
      },
    ],
  })
  .job('typecheck', {
    inputs: [
      'niwa/**',
      'ido/**',
      'mon/**',
      'teire/**',
      'test/**',
      'package.json',
      'bun.lock',
      'bunfig.toml',
      'tsconfig.json',
      '.bun-version',
    ],
    egress: BUN_EGRESS,
    steps: [
      setup.bun(),
      installDeps,
      {
        name: 'Typecheck (tsc --noEmit)',
        async do(ctx) {
          const { code, stdout, stderr } = await ctx.sh.nothrow`bun run typecheck`
          const output = `${stdout}\n${stderr}`.trim()
          if (output) await report({ text: output, format: 'tsc' }).do(ctx)
          if (code !== 0) throw new Error(`Typecheck failed with exit code ${code}`)
        },
      },
    ],
  })
  .job('test', {
    inputs: [
      'niwa/**',
      'ido/**',
      'mon/**',
      'teire/**',
      'test/**',
      'package.json',
      'bun.lock',
      'bunfig.toml',
      'tsconfig.json',
      '.bun-version',
      '.gitleaks.toml',
      '.github/dependabot.yml',
    ],
    egress: BUN_EGRESS,
    steps: [
      setup.bun(),
      setupGitleaks,
      installDeps,
      {
        name: 'Run test suite (bun test)',
        async do(ctx) {
          const junitPath = join(ctx.workspace, 'junit.xml')
          const runAsRootOnLinux = process.platform === 'linux' && process.getuid?.() === 0
          let stageDir: string | undefined
          try {
            let code: number
            if (runAsRootOnLinux) {
              // Drop CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH so chmod 000 tests (e.g. niwa/test/hostile.test.ts)
              // enforce POSIX permissions even when the CI container runs as uid 0.
              const canDropCaps =
                await ctx.sh.nothrow`setpriv --inh-caps=-dac_override,-dac_read_search --bounding-set=-dac_override,-dac_read_search bun --version`
              if (canDropCaps.code === 0) {
                ;({ code } =
                  await ctx.sh.nothrow`setpriv --inh-caps=-dac_override,-dac_read_search --bounding-set=-dac_override,-dac_read_search bun test --timeout 60000 --reporter=junit --reporter-outfile=junit.xml`)
              } else {
                // Fallback when CAP_SETPCAP is unavailable: run as nobody (65534:65534) with world-readable tools and writable HOME/out.
                stageDir = mkdtempSync(join(tmpdir(), 'niwa-ci-test-'))
                const binDir = join(stageDir, 'bin')
                const fakeHome = join(stageDir, 'home')
                const outDir = join(stageDir, 'out')
                mkdirSync(binDir, { recursive: true })
                mkdirSync(fakeHome, { recursive: true })
                mkdirSync(outDir, { recursive: true })
                chmodSync(stageDir, 0o755)
                chmodSync(binDir, 0o755)
                chmodSync(fakeHome, 0o777)
                chmodSync(outDir, 0o777)
                // The tests of mon make their projects here: a sandbox hides the temporary folder.
                const monDir = join(ctx.workspace, 'node_modules', '.mon-test')
                mkdirSync(monDir, { recursive: true })
                chmodSync(monDir, 0o777)
                for (const tool of ['bun', 'gitleaks']) {
                  const found = await ctx.sh.nothrow`command -v ${tool}`
                  const srcBin = found.stdout.trim()
                  if (found.code === 0 && srcBin) {
                    const dstBin = join(binDir, tool)
                    copyFileSync(srcBin, dstBin)
                    chmodSync(dstBin, 0o755)
                  }
                }
                const stageJunit = join(outDir, 'junit.xml')
                const testPath = `${binDir}:${ctx.env.PATH ?? '/usr/local/bin:/usr/bin:/bin'}`
                const hasSetpriv = (await ctx.sh.nothrow`command -v setpriv`).code === 0
                if (hasSetpriv) {
                  ;({ code } =
                    await ctx.sh.nothrow`env PATH=${testPath} HOME=${fakeHome} setpriv --reuid=65534 --regid=65534 --clear-groups bun test --timeout 60000 --reporter=junit --reporter-outfile=${stageJunit}`)
                } else {
                  ;({ code } =
                    await ctx.sh.nothrow`su -s /bin/sh nobody -c ${`PATH="${testPath}" HOME="${fakeHome}" bun test --timeout 60000 --reporter=junit --reporter-outfile="${stageJunit}"`}`)
                }
                if (existsSync(stageJunit)) copyFileSync(stageJunit, junitPath)
              }
            } else {
              ;({ code } = await ctx.sh.nothrow`bun test --timeout 60000 --reporter=junit --reporter-outfile=junit.xml`)
            }
            if (existsSync(junitPath)) {
              await report({ file: 'junit.xml', format: 'junit' }).do(ctx)
            }
            if (code !== 0) throw new Error(`bun test exited with code ${code}`)
          } finally {
            rmSync(junitPath, { force: true })
            if (stageDir) rmSync(stageDir, { recursive: true, force: true })
          }
        },
      },
    ],
  })
  .job('self-audit', {
    inputs: [
      'niwa/**',
      'ido/**',
      'mon/**',
      'teire/**',
      'test/**',
      'package.json',
      'bun.lock',
      'bunfig.toml',
      '.bun-version',
      '.gitleaks.toml',
      '.gitattributes',
      '.gitignore',
      '.github/**',
      '.source/**',
      'AGENTS.md',
      'README.md',
      'LICENSE',
    ],
    egress: BUN_EGRESS,
    steps: [
      setup.bun(),
      setupGitleaks,
      installDeps,
      {
        name: 'Audit dependencies (bun audit)',
        run: 'bun audit',
      },
      {
        name: 'Scan repository for secrets (gitleaks)',
        run: 'gitleaks dir . --no-banner --redact --verbose',
      },
      {
        name: 'Smoke test & self-audit niwa CLI',
        async do(ctx) {
          const scratch = mkdtempSync(join(tmpdir(), 'niwa-ci-audit-'))
          const fakeHome = join(scratch, 'home')
          const fakeCfg = join(scratch, 'cfg')
          const fakeState = join(scratch, 'state')
          const cleanRepo = join(scratch, 'clean-repo')
          mkdirSync(fakeHome, { recursive: true })
          mkdirSync(fakeCfg, { recursive: true })
          mkdirSync(fakeState, { recursive: true })
          mkdirSync(cleanRepo, { recursive: true })

          try {
            // 1. Launcher & catalog smoke test.
            const { stdout: listOut } = await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} ./niwa/niwa list`
            for (const id of ['K001', 'K002', 'K003', 'K004', 'K005', 'K006', 'K007', 'K008', 'K011', 'K012', 'K013']) {
              if (!listOut.includes(id)) throw new Error(`niwa list missing kata ${id}`)
            }

            // 2. niwa follows its own rules: the repository kata on this repository (K003 with real gitleaks), and K011. Saves history.
            // Not K004: it speaks of work in progress on a machine, and a CI checkout is a detached HEAD by nature.
            await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} XDG_CONFIG_HOME=${fakeCfg} XDG_STATE_HOME=${fakeState} ./niwa/niwa check K001 K002 K003 K011 K012 K014 --repo . --verbose --save`

            // 3. Verify diff & report pipeline on saved run.
            await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} XDG_CONFIG_HOME=${fakeCfg} XDG_STATE_HOME=${fakeState} ./niwa/niwa diff`
            await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} XDG_CONFIG_HOME=${fakeCfg} XDG_STATE_HOME=${fakeState} ./niwa/niwa report --format md`
            const { stdout: reportJson } = await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} XDG_CONFIG_HOME=${fakeCfg} XDG_STATE_HOME=${fakeState} ./niwa/niwa report --format json`
            const parsed = JSON.parse(reportJson) as {
              schema: number
              incomplete: boolean
              new: unknown[]
              errors: unknown[]
            }
            if (parsed.schema !== 1 || parsed.incomplete || parsed.new.length !== 0 || parsed.errors.length !== 0) {
              throw new Error(`Unexpected niwa report JSON: ${reportJson}`)
            }

            // 4. Second run + diff idempotence check (0 new, 0 resolved, 0 status/config changes).
            const { stdout: secondRun } = await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} XDG_CONFIG_HOME=${fakeCfg} XDG_STATE_HOME=${fakeState} ./niwa/niwa check K001 K002 K003 K011 K012 K014 --repo . --json --save`
            // A skipped kata exits 0 too: this repository went unchecked here for a while, taken for one without identity.
            const own = (JSON.parse(secondRun) as { kata: string; scope: string; status: string }[]).filter((r) => r.scope === 'repo')
            if (own.length !== 5 || own.some((r) => r.status !== 'ok')) {
              throw new Error(`This repository was not checked by every kata: ${JSON.stringify(own.map((r) => [r.kata, r.status]))}`)
            }
            const { stdout: diff2Json } = await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} XDG_CONFIG_HOME=${fakeCfg} XDG_STATE_HOME=${fakeState} ./niwa/niwa diff --json`
            const diff2 = JSON.parse(diff2Json) as {
              incomplete: boolean
              new: unknown[]
              resolved: unknown[]
              statusChanges: unknown[]
              configChanges: unknown[]
              errors: unknown[]
            }
            if (
              diff2.incomplete ||
              diff2.new.length !== 0 ||
              diff2.resolved.length !== 0 ||
              diff2.statusChanges.length !== 0 ||
              diff2.configChanges.length !== 0 ||
              diff2.errors.length !== 0
            ) {
              throw new Error(`Expected clean second-run diff, got: ${diff2Json}`)
            }

            // 5. Run K002 on a clean git snapshot (avoids false positives from CI runner .git/config auth headers).
            await ctx.sh`git archive HEAD | tar -x -C ${cleanRepo}`
            await ctx.sh`git -C ${cleanRepo} init -q`
            await ctx.sh`git -C ${cleanRepo} config user.email ci@niwa.local`
            await ctx.sh`git -C ${cleanRepo} config user.name niwa-ci`
            await ctx.sh`git -C ${cleanRepo} add -A`
            await ctx.sh`git -C ${cleanRepo} commit -q -m snapshot`
            await ctx.sh`git -C ${cleanRepo} remote add origin https://source.tanstack.com/@mauc/niwa.git`
            await ctx.sh`env -i PATH=${ctx.env.PATH} HOME=${fakeHome} XDG_CONFIG_HOME=${fakeCfg} XDG_STATE_HOME=${fakeState} ./niwa/niwa check K002 --repo ${cleanRepo} --verbose`
          } finally {
            rmSync(scratch, { recursive: true, force: true })
          }
        },
      },
    ],
  })
  .requireAll('gate', { needs: ['hygiene', 'typecheck', 'test', 'self-audit'] })
