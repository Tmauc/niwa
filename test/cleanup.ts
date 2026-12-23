// Loaded by bunfig.toml before every test file: this afterAll runs once, after the last file.
import { afterAll } from "bun:test";
import { removeTempDirs } from "./temp";

afterAll(removeTempDirs);
