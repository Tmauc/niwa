// Entry point. Run it through the ./ido launcher: a plain `bun src/index.ts` from a repository would
// load that repository's bunfig.toml, tsconfig.json and .env (see ../ido).
import { main } from "./cli";

process.exitCode = await main(process.argv.slice(2), process.env, console.log, console.error);
