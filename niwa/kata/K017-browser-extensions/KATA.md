# K017 · Browser extensions

**Why:** a browser extension granted access to every site can read open sessions, mail, tokens, and passwords typed into pages. Developer-mode unpacked installs, sideloads, enterprise-forced extensions, and obsolete Manifest V2 packages enlarge that attack surface without drawing attention.

**Target:** `machine` (home folder). Inspects every profile it finds for:

| Browser | Linux | macOS | Windows |
|---|---|---|---|
| **Google Chrome** | `$XDG_CONFIG_HOME/google-chrome`, Flatpak `com.google.Chrome` | `~/Library/Application Support/Google/Chrome` | `%LOCALAPPDATA%\Google\Chrome\User Data` |
| **Chromium** | `$XDG_CONFIG_HOME/chromium`, Snap `chromium`, Flatpak `org.chromium.Chromium` | `~/Library/Application Support/Chromium` | `%LOCALAPPDATA%\Chromium\User Data` |
| **Microsoft Edge** | `$XDG_CONFIG_HOME/microsoft-edge`, Flatpak `com.microsoft.Edge` | `~/Library/Application Support/Microsoft Edge` | `%LOCALAPPDATA%\Microsoft\Edge\User Data` |
| **Brave** | `$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser`, Flatpak `com.brave.Browser` | `~/Library/Application Support/BraveSoftware/Brave-Browser` | `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data` |
| **Vivaldi** | `$XDG_CONFIG_HOME/vivaldi`, Flatpak `com.vivaldi.Vivaldi` | `~/Library/Application Support/Vivaldi` | `%LOCALAPPDATA%\Vivaldi\User Data` |
| **Arc** | *(no official desktop build)* | `~/Library/Application Support/Arc/User Data` | `%LOCALAPPDATA%\Packages\TheBrowserCompany.Arc_*\LocalCache\Local\Arc\User Data` |
| **Firefox** | `~/.mozilla/firefox`, Snap `firefox`, Flatpak `org.mozilla.firefox` | `~/Library/Application Support/Firefox/Profiles` | `%APPDATA%\Mozilla\Firefox\Profiles` |

**No malicious extension list:** K017 intentionally does **not** ship or consult a list of known malicious browser extensions. `niwa` runs strictly offline without a curated feed of store IDs; shipping a hand-picked static list inside the repository would go stale within days and create a false sense of safety (giving a clean result for newly compromised or renamed extensions). Instead, K017 audits the **capabilities and installation provenance** visible locally in each profile.

**Privacy boundary (strict):** K017 reads **only**:

- Chromium-family browsers: the `extensions.settings` object inside each profile's `Preferences` and `Secure Preferences` (keeping only `location`, `state`, `disable_reasons`, `from_webstore`, `path`, and `manifest.version` — never printing `path` or `version`), and each active extension's `manifest.json` (plus `_locales/<locale>/messages.json` to resolve `__MSG_*__` names).
- Firefox: each profile's `extensions.json` (`addons` entries: `id`, `type`, `active`, `userDisabled`, `appDisabled`, `location`, `signedState`, `sourceURI`, `rootURI`, `path`, `defaultLocale.name`) and each active extension's `manifest.json` (and locale messages) read directly from its `.xpi` ZIP archive or unpacked folder — never extracted to disk and never printing `sourceURI`, `rootURI`, or local `path`.

K017 **never** opens cookies, history, logins, passwords, sessions, bookmarks, local storage, or any browser database, and never reads or prints profile account names or email addresses. Custom profile folder names and roots outside the home directory use stable pseudonyms.

**Built-in extensions skipped:** Chromium component extensions (`kComponent = 5`, `kExternalComponent = 10` in [manifest.mojom](https://chromium.googlesource.com/chromium/src/+/main/extensions/common/mojom/manifest.mojom)) and Firefox built-in/system add-ons (`app-builtin`, `app-builtin-addons`, `app-system-profile`, `app-system-defaults`, `app-system-addons`), as well as non-extension Firefox add-ons (`theme`, `dictionary`, `locale`, `sitepermission`).

**Rules:**

| Rule | Severity | Finding |
|---|---|---|
| `EXT-BROAD-ACCESS` | `medium` | An **enabled** extension declares broad site access (`<all_urls>`, `*://*/*`, `https://*/*`, `http://*/*` in `permissions`, `host_permissions`, or `content_scripts[].matches`) **and** at least one powerful permission (`webRequest`, `webRequestBlocking`, `webRequestAuthProvider`, `cookies`, `nativeMessaging`, `debugger`, `scripting`, `proxy`, `management`). Grouped into one finding per extension and profile, explaining in plain words what it can do. `optional_permissions` and `activeTab` are not flagged |
| `EXT-SIDELOADED` | `medium` | An **enabled** extension loaded unpacked (developer mode), from the command line, via external preferences/registry, explicitly marked `from_webstore: false` on Chromium, or on Firefox unsigned (`signedState` `0` or `-1`), unpacked (not `.xpi`), from an external location, or from a non-`addons.mozilla.org` `sourceURI`. Check the update source. Local metadata alone cannot confirm store review or automatic updates |
| `EXT-POLICY-FORCED` | `medium` | An extension forced by an enterprise/system policy (Chromium `location` `7` or `9`, Firefox `app-policy`). Reported whether enabled or disabled because a policy keeps it installed |
| `EXT-UNSUPPORTED-MV2` | `low` | An **enabled** extension whose `manifest_version` is older than `3` on Chromium-family browsers (see [Chrome MV2 deprecation timeline](https://developer.chrome.com/docs/extensions/develop/migrate/mv2-deprecation-timeline)) or older than `2` on Firefox (Mozilla officially [continues to support Manifest V2](https://blog.mozilla.org/addons/)) |

**Why severities stay `low` or `medium`:** legitimate tools such as password managers and ad blockers require all-sites access plus permissions like `webRequest`, `cookies`, or `scripting`. Because an offline audit cannot distinguish a trusted password manager from a hostile extension holding the same rights, K017 never reports `high` or `critical`.

**Stable IDs and ignoring by ID:** every finding uses `id: "<browser>:<extension_id>"` in lowercase (never a version number, never a permission list). One `ignore` entry accepts a trusted extension across all rules and profiles of that browser, surviving version updates:

```json
{
  "ignore": [
    { "kata": "K017", "id": "chrome:nngceckbapebfimnlniiiahkandclblb", "reason": "Bitwarden password manager" },
    { "kata": "K017", "id": "firefox:ublock0@raymondhill.net", "reason": "uBlock Origin ad blocker" }
  ]
}
```

**Hostile input and unreadable files:** symbolic links are refused on browser data directories, profile config files (`Preferences`, `Secure Preferences`, `extensions.json`), extension directories, manifests, locale files, and `.xpi` archives (and symlink entries inside `.xpi` archives). Reads are non-blocking and bounded (`Preferences` 16 MB, `extensions.json` 8 MB, `manifest.json` 512 KB, locale `messages.json` 256 KB, `.xpi` 64 MB with central directory capped at 2 MB and inflate output bounded to protect against zip bombs). Extension names are cleaned and control/bidi/ANSI characters removed. Unreadable, malformed, symlinked, or oversized files are reported as errors (exit code `3`) while keeping findings from everything else that could be read.

**Check:** `niwa check K017`.

**Apply:** by hand. Disable or remove unwanted extensions from the browser's extensions page (`chrome://extensions`, `edge://extensions`, `brave://extensions`, `vivaldi://extensions`, `about:addons`). For policy-forced extensions, inspect the browser's policy page (`chrome://policy`, `edge://policy`, `about:policies`). Accept legitimate tools with a single `ignore` entry by `id`.

**Limits:**
- Does not inspect extension JavaScript source code, dynamic rules, or runtime granted permissions (only static manifests and profile extension state).
- Does not read OS-level policy stores directly (`/etc/opt/chrome/policies/`, Windows Registry `ExtensionInstallForcelist`, macOS MDM plists, Firefox `distribution/policies.json`) — only what the browser records in each profile.
- Firefox extensions using legacy proxy pointer files (plain-text path files without an entry in `extensions.json`) are not followed.
- ZIP64 and multi-disk `.xpi` archives are refused as errors.
- Brave retains a small built-in allowlist for a few legacy MV2 extensions even though Chromium removed MV2; on Brave they may still trigger `EXT-UNSUPPORTED-MV2` (`low`).
- On Arc for Windows, only Store package directories matching `TheBrowserCompany.Arc_*` under `%LOCALAPPDATA%\Packages` are searched.
