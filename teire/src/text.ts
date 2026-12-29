// Small table of reader-facing texts for the daily summary and pull request descriptions ("en" default, "fr" optional).
import type { Lang } from "./config";

export interface Messages {
  severity: Record<string, [string, string]>;
  none: string;
  count: {
    finding: [string, string];
    unrechecked: [string, string];
    otherPlace: [string, string];
    otherMissing: (n: number) => string;
    otherTopics: (n: number) => string;
    otherPrs: (n: number) => string;
    newFinding: [string, string];
    resolvedFinding: [string, string];
    waitingPr: [string, string];
    age: (days: number) => string;
  };
  missing: {
    ido: (code: string, detail: string) => string;
    stopped: string;
    incomplete: string;
    skipped: (kata: string, reason: string) => string;
    notRechecked: (n: number) => string;
    htmlReport: (detail: string) => string;
    truncated: string;
    niwaList: (detail: string) => string;
    applyPreview: (lot: string, detail: string) => string;
    dependabot: (detail: string) => string;
    dependabotLimit: (limit: number) => string;
    proposalLimit: (limit: number) => string;
    invalidPr: (id: string) => string;
    nonDependabotAuthor: (id: string, author: string) => string;
    unknownAuthor: string;
    incompleteCommits: (id: string) => string;
    prError: (id: string, detail: string) => string;
    noCode: string;
    code: (c: string) => string;
  };
  daily: {
    incompleteHeader: (items: string, more: string) => string;
    baseline: (levels: string) => string;
    changes: (newText: string, resolvedText: string, levels: string) => string;
    nothingNew: (levels: string) => string;
    urgentBaseline: string;
    urgentNew: string;
    otherPlaces: (n: number) => string;
    readyToMerge: (list: string) => string;
    unreadableChecks: (list: string) => string;
    noChecks: (list: string) => string;
    greenOnGithubFailingHere: (list: string) => string;
    failingPrs: (list: string) => string;
    proposals: (list: string) => string;
    waitingPrs: (n: number, list: string) => string;
    fixableWithoutAgent: (items: string) => string;
    fullReport: (path: string) => string;
  };
  propose: {
    how: Record<string, string>;
    intro: string;
    majorIntro: (pkg: string, from: string, to: string) => string;
    majorLink: (url: string) => string;
    majorReleaseNotes: string;
    majorCompanions: (packages: string) => string;
    fixedHeading: string;
    tableHeader: string;
    overrideNote: (packages: string) => string;
    verifiedHeading: string;
    rescanBullet: string;
    passedBullet: (commands: string) => string;
    nothing: string;
    notProvenBullet: (commands: string) => string;
    retriedBullet: (commands: string) => string;
    noTestWarning: string;
    packagesChanged: (count: number, minAgeDays: number) => string;
    bunLock: (version: string) => string;
    remainingHeading: string;
    noRemaining: string;
    remainingPublic: (count: number) => string;
  };
  ship: {
    title: (item: number) => string;
    body: (sha256: string, item: number) => string;
  };
}

const plural = (n: number, [one, many]: [string, string]) => `${n} ${n > 1 ? many : one}`;

export const MESSAGES: Record<Lang, Messages> = {
  en: {
    severity: {
      critical: ["critical", "critical"],
      high: ["high", "high"],
      medium: ["medium", "medium"],
      low: ["low", "low"],
      none: ["no severity", "no severity"],
    },
    none: "none",
    count: {
      finding: ["finding", "findings"],
      unrechecked: ["finding not rechecked", "findings not rechecked"],
      otherPlace: ["other place", "other places"],
      otherMissing: n => ` and ${n} more`,
      otherTopics: n => `- and ${n} more topics in the report`,
      otherPrs: n => ` and ${n} more`,
      newFinding: ["new", "new"],
      resolvedFinding: ["resolved", "resolved"],
      waitingPr: ["PR remains", "PRs remain"],
      age: n => `${n} ${n === 1 ? "day" : "days"}`,
    },
    missing: {
      ido: (code, detail) => `packages (ido, exit ${code}): ${detail}`,
      stopped: "stopped",
      incomplete: "niwa: incomplete run",
      skipped: (kata, reason) => `${kata} checked nothing: ${reason}`,
      notRechecked: n => `niwa: ${plural(n, ["finding not rechecked", "findings not rechecked"])}`,
      htmlReport: detail => `HTML report: ${detail}`,
      truncated: "truncated",
      niwaList: detail => `niwa list: ${detail}`,
      applyPreview: (lot, detail) => `preview of the fixes of ${lot}: ${detail}`,
      dependabot: detail => `Dependabot PRs: ${detail}`,
      dependabotLimit: limit => `Dependabot PRs: more than ${limit}, the rest were not read`,
      proposalLimit: limit => `teire's own PRs: more than ${limit}, the rest were not read`,
      invalidPr: id => `Dependabot PR: invalid entry ignored (${id})`,
      nonDependabotAuthor: (id, author) => `PR ${id}: non-Dependabot author (${author})`,
      unknownAuthor: "unknown",
      incompleteCommits: id => `PR ${id}: incomplete commit history`,
      prError: (id, detail) => `PR ${id}: ${detail}`,
      noCode: "none",
      code: c => `exit ${c}`,
    },
    daily: {
      incompleteHeader: (items, more) => `**INCOMPLETE RUN:** ${items}${more}`,
      baseline: levels => `First run, starting point. Open findings: ${levels}.`,
      changes: (newText, resolvedText, levels) => `${newText}, ${resolvedText}. Open findings: ${levels}.`,
      nothingNew: levels => `Nothing new. Open findings: ${levels}.`,
      urgentBaseline: "**Most severe**",
      urgentNew: "**New and severe**",
      otherPlaces: n => ` and ${plural(n, ["other place", "other places"])}`,
      readyToMerge: list => `**PRs ready to merge**: ${list}`,
      unreadableChecks: list => `**PRs passing locally, check on GitHub**: ${list}. The token cannot read checks there: add read permissions for Actions and Commit statuses.`,
      noChecks: list => `**PRs passing locally, with no check on GitHub**: ${list}. Read the change before merging.`,
      greenOnGithubFailingHere: list => `**PRs green on GitHub but failing locally** (no network, busy machine, or real defect): ${list}`,
      failingPrs: list => `**Failing PRs**: ${list}`,
      proposals: list => `**Security fixes to review** (drafts opened by teire, some findings above end once they are merged): ${list}`,
      waitingPrs: (n, list) => `${plural(n, ["PR remains", "PRs remain"])} to test in upcoming runs${list ? `: ${list}` : "."}`,
      fixableWithoutAgent: items => `**Fixable without an agent**: ${items}`,
      fullReport: path => `Full report: ${path}`,
    },
    propose: {
      how: { "in-range": "lockfile only", direct: "declared range raised", override: "override added" },
      intro: "Security update prepared and verified **without an agent**. Nothing is merged: the decision is yours.",
      majorIntro: (pkg, from, to) => `Major security update (**may contain breaking changes**): ${pkg} from ${from} to ${to}, prepared and verified **without an agent**. Nothing is merged: the decision is yours.`,
      majorLink: url => `- npm page: ${url}`,
      majorReleaseNotes: "- **Read the release notes** before merging: a major version can change behavior beyond what automated tests cover.",
      majorCompanions: packages => `- Moved together to satisfy peer ranges: ${packages}.`,
      fixedHeading: "## What was fixed",
      tableHeader: "| Package | Before | After | How |",
      overrideNote: packages => `**Override to remove later**: ${packages}, once the parent dependency requests a fixed version itself.`,
      verifiedHeading: "## What was verified",
      rescanBullet: "- A fresh vulnerability scan: the flaws in the table are gone and no new ones appeared.",
      passedBullet: commands => `- Passed before **and** after in a sandbox: ${commands}.`,
      nothing: "nothing",
      notProvenBullet: commands => `- **Not proven**: ${commands} already failed before, or cannot run without network access.`,
      retriedBullet: commands => `- **Second run needed**: ${commands} failed once, then passed. Unstable or slow test, to keep in mind.`,
      noTestWarning: "- **No test suite could confirm this**: try the application before merging.",
      packagesChanged: (count, minAgeDays) => `- ${count} packages changed version in total, all published at least ${minAgeDays} days ago.`,
      bunLock: version => `- \`bun.lock\` was written by Bun ${version}, which may differ from the version this repository pins.`,
      remainingHeading: "## What remains",
      noRemaining: "No known vulnerabilities left in these lockfiles.",
      remainingPublic: count => (count > 1 ? `${count} known vulnerabilities remain, to handle separately.` : "One known vulnerability remains, to handle separately."),
    },
    ship: {
      title: item => `teire: item ${item}`,
      body: (sha256, item) => `Verified by teire (receipt ${sha256}), approved on item ${item}.`,
    },
  },
  fr: {
    severity: {
      critical: ["critique", "critiques"],
      high: ["élevé", "élevés"],
      medium: ["moyen", "moyens"],
      low: ["faible", "faibles"],
      none: ["sans gravité", "sans gravité"],
    },
    none: "aucun",
    count: {
      finding: ["constat", "constats"],
      unrechecked: ["constat non revérifié", "constats non revérifiés"],
      otherPlace: ["autre endroit", "autres endroits"],
      otherMissing: n => ` et ${n} autres`,
      otherTopics: n => `- et ${n} autres sujets dans le rapport`,
      otherPrs: n => ` et ${n} autres`,
      newFinding: ["nouveau", "nouveaux"],
      resolvedFinding: ["réglé", "réglés"],
      waitingPr: ["PR reste", "PR restent"],
      age: n => plural(n, ["jour", "jours"]),
    },
    missing: {
      ido: (code, detail) => `paquets (ido, code ${code}) : ${detail}`,
      stopped: "arrêté",
      incomplete: "niwa : passage incomplet",
      skipped: (kata, reason) => `${kata} n'a rien contrôlé : ${reason}`,
      notRechecked: n => `niwa : ${plural(n, ["constat non revérifié", "constats non revérifiés"])}`,
      htmlReport: detail => `rapport HTML : ${detail}`,
      truncated: "tronqué",
      niwaList: detail => `niwa list : ${detail}`,
      applyPreview: (lot, detail) => `aperçu des corrections de ${lot} : ${detail}`,
      dependabot: detail => `PR Dependabot : ${detail}`,
      dependabotLimit: limit => `PR Dependabot : plus de ${limit}, les suivantes ne sont pas lues`,
      proposalLimit: limit => `PR de teire : plus de ${limit}, les suivantes ne sont pas lues`,
      invalidPr: id => `PR Dependabot : entrée invalide ignorée (${id})`,
      nonDependabotAuthor: (id, author) => `PR ${id} : auteur non Dependabot (${author})`,
      unknownAuthor: "inconnu",
      incompleteCommits: id => `PR ${id} : historique des commits incomplet`,
      prError: (id, detail) => `PR ${id} : ${detail}`,
      noCode: "aucun",
      code: c => `code ${c}`,
    },
    daily: {
      incompleteHeader: (items, more) => `**RELEVÉ INCOMPLET :** ${items}${more}`,
      baseline: levels => `Premier passage, point de départ. Constats ouverts : ${levels}.`,
      changes: (newText, resolvedText, levels) => `${newText}, ${resolvedText}. Constats ouverts : ${levels}.`,
      nothingNew: levels => `Rien de neuf. Constats ouverts : ${levels}.`,
      urgentBaseline: "**Les plus graves**",
      urgentNew: "**Nouveaux et graves**",
      otherPlaces: n => ` et ${plural(n, ["autre endroit", "autres endroits"])}`,
      readyToMerge: list => `**PR prêtes à fusionner** : ${list}`,
      unreadableChecks: list => `**PR qui passent ici, à vérifier sur GitHub** : ${list}. Le jeton ne peut pas y lire les contrôles : ajoute-lui les droits de lecture « Actions » et « Commit statuses ».`,
      noChecks: list => `**PR qui passent ici, sans aucun contrôle sur GitHub** : ${list}. Lis le changement avant de fusionner.`,
      greenOnGithubFailingHere: list => `**PR vertes sur GitHub mais en échec ici** (réseau coupé, machine chargée ou vrai défaut) : ${list}`,
      failingPrs: list => `**PR en échec** : ${list}`,
      proposals: list => `**Corrections de sécurité à relire** (brouillons ouverts par teire ; les fusionner règle une partie des constats) : ${list}`,
      waitingPrs: (n, list) => `${plural(n, ["PR reste", "PR restent"])} à tester aux prochains passages${list ? ` : ${list}` : "."}`,
      fixableWithoutAgent: items => `**Corrigeable sans IA** : ${items}`,
      fullReport: path => `Rapport complet : ${path}`,
    },
    propose: {
      how: { "in-range": "lockfile seul", direct: "version déclarée relevée", override: "surcharge ajoutée" },
      intro: "Mise à jour de sécurité préparée et vérifiée **sans IA**. Rien n'est fusionné : c'est à toi de décider.",
      majorIntro: (pkg, from, to) => `Mise à jour de sécurité **majeure** (**peut contenir des changements incompatibles**) : ${pkg} de ${from} vers ${to}, préparée et vérifiée **sans IA**. Rien n'est fusionné : c'est à toi de décider.`,
      majorLink: url => `- Page npm : ${url}`,
      majorReleaseNotes: "- **Lis les notes de version** avant de fusionner : une version majeure peut changer des comportements non couverts par les tests.",
      majorCompanions: packages => `- Déplacés ensemble pour satisfaire les peer dependencies : ${packages}.`,
      fixedHeading: "## Ce qui est corrigé",
      tableHeader: "| Paquet | Avant | Après | Comment |",
      overrideNote: packages => `**Surcharge à retirer plus tard** : ${packages}, quand la dépendance qui l'amène demandera elle-même une version corrigée.`,
      verifiedHeading: "## Ce qui a été vérifié",
      rescanBullet: "- Un nouveau relevé des failles : celles du tableau ont disparu, aucune nouvelle n'est apparue.",
      passedBullet: commands => `- Réussi avant **et** après, dans un bac à sable : ${commands}.`,
      nothing: "rien",
      notProvenBullet: commands => `- **Non prouvé** : ${commands} échouait déjà avant, ou ne peut pas marcher sans réseau.`,
      retriedBullet: commands => `- **Réussi au deuxième essai seulement** : ${commands}. Test instable ou trop lent, à garder en tête.`,
      noTestWarning: "- **Aucun test n'a pu le confirmer** : essaie l'application avant de fusionner.",
      packagesChanged: (count, minAgeDays) => `- ${count} paquets changent de version en tout, tous publiés depuis au moins ${minAgeDays} jours.`,
      bunLock: version => `- \`bun.lock\` écrit par Bun ${version}, qui peut différer de la version épinglée par ce dépôt.`,
      remainingHeading: "## Ce qui reste",
      noRemaining: "Aucune faille connue dans ces lockfiles.",
      remainingPublic: count => (count > 1 ? `${count} failles connues restent, à traiter à part.` : "Une faille connue reste, à traiter à part."),
    },
    ship: {
      title: item => `teire: item ${item}`,
      body: (sha256, item) => `Vérifié par teire (reçu ${sha256}), approuvé sur l'item ${item}.`,
    },
  },
};

export const formatCount = (n: number, pair: [string, string]) => plural(n, pair);
