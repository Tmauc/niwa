import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export const tempDir = () => mkdtempSync(join(tmpdir(), "niwa-test-"));

/** Writes files under root; an entry whose content starts with #! is made executable. */
export function tree(root: string, files: Record<string, string>): string {
  for (const [path, content] of Object.entries(files)) {
    const full = join(root, path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
    if (content.startsWith("#!")) chmodSync(full, 0o755);
  }
  return root;
}
