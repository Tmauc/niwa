// Python simple index (uv, pip): PEP 691 JSON read from the registry, served as JSON or PEP 503 HTML.
// PyPI accepts new files on an old release, so the age is that of each file (PEP 700 upload-time).
import { normalizeName } from "../policy";
import { canonicalVersion } from "./pep440";
import { type Item, type Json, type Registry, isObject, objectOf } from "./registry";
import { publicationDate } from "./verdict";

export const PYPI_NAME = /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i;
export const SIMPLE_JSON = "application/vnd.pypi.simple.v1+json";
export const SIMPLE_HTML = "application/vnd.pypi.simple.v1+html";

interface PyItem extends Item {
  file: Json;
}

/** The version a file name carries, null when it is not a wheel or sdist of this project. */
export function versionOf(filename: string, project: string): string | null {
  const wheel = filename.endsWith(".whl");
  const stem = filename.replace(/\.(whl|tar\.gz|tar\.bz2|tar\.xz|tgz|zip)$/i, "");
  if (stem === filename || !/^[\w.+!-]+$/.test(filename)) return null;
  if (wheel) {
    const parts = stem.split("-");
    return parts.length >= 5 && parts.length <= 6 && normalizeName("PyPI", parts[0]!) === project && canonicalVersion(parts[1]!) ? parts[1]! : null;
  }
  // The name of an old sdist may hold dashes, and so may its version: the split that gives this project.
  for (let i = stem.indexOf("-"); i > 0; i = stem.indexOf("-", i + 1)) {
    const version = stem.slice(i + 1);
    if (normalizeName("PyPI", stem.slice(0, i)) === project && canonicalVersion(version)) return version;
  }
  return null;
}

/** The registry's own path is kept in the URL, so that a uv.lock can be turned back into a public one. */
const pathOf = (url: string) => decodeURIComponent(new URL(url).pathname).slice(1);

const escape = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const metadataHash = (file: Json) => {
  const value = file["core-metadata"] ?? file["data-dist-info-metadata"];
  return isObject(value) && typeof value.sha256 === "string" ? `sha256=${value.sha256}` : value === true ? "true" : undefined;
};

function html(name: string, files: Json[]): string {
  const links = files.map((f) => {
    const [algorithm, digest] = Object.entries(isObject(f.hashes) ? f.hashes : {})[0] ?? [];
    const metadata = metadataHash(f);
    const attributes = [
      `href="${escape(`${f.url}${algorithm ? `#${algorithm}=${digest}` : ""}`)}"`,
      ...(typeof f["requires-python"] === "string" ? [`data-requires-python="${escape(f["requires-python"])}"`] : []),
      ...(metadata ? [`data-core-metadata="${escape(metadata)}"`] : []),
    ];
    return `<a ${attributes.join(" ")}>${escape(String(f.filename))}</a><br>`;
  });
  return `<!DOCTYPE html><html><head><meta name="pypi:repository-version" content="1.1"><title>${escape(name)}</title></head><body>\n${links.join("\n")}\n</body></html>\n`;
}

export const pypi: Registry = {
  ecosystem: "PyPI",
  url: (base, name) => `${base}/${normalizeName("PyPI", name)}/`,
  accept: SIMPLE_JSON,
  types: [SIMPLE_JSON, SIMPLE_HTML],
  parse(text, name) {
    const project = normalizeName("PyPI", name);
    const doc = objectOf(JSON.parse(text), "project page");
    if (normalizeName("PyPI", String(doc.name)) !== project) throw new Error(`project page of ${JSON.stringify(doc.name)}`);
    if (!Array.isArray(doc.files)) throw new Error("files: list expected");
    const items = doc.files.flatMap((raw): PyItem[] => {
      const file = objectOf(raw, "file");
      if (typeof file.filename !== "string" || typeof file.url !== "string") throw new Error("file without a name or URL");
      const urlPath = pathOf(file.url);
      if (urlPath.split("/").at(-1) !== file.filename) throw new Error(`file URL does not match filename ${file.filename}`);
      const version = versionOf(file.filename, project);
      // Eggs, installers and odd names: no version to judge, so not served (nothing installs them today).
      if (version === null) return [];
      return [{ version, publishedAt: publicationDate(file["upload-time"]), withdrawn: file.yanked !== undefined && file.yanked !== false, files: [pathOf(file.url)], url: new URL(file.url).href, file }];
    });
    return {
      items,
      render(kept, gate, type) {
        const files = (kept as PyItem[]).map(({ file }) => ({ ...file, url: `${gate}/pypi/files/${project}/${pathOf(String(file.url)).split("/").map(encodeURIComponent).join("/")}`, provenance: undefined }));
        if (type === SIMPLE_HTML) return html(project, files);
        const left = new Set((kept as PyItem[]).map((i) => canonicalVersion(i.version)));
        const versions = Array.isArray(doc.versions) ? doc.versions.filter((v) => left.has(canonicalVersion(String(v)))) : undefined;
        return JSON.stringify({ ...doc, files, versions });
      },
    };
  },
};
