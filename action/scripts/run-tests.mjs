import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const actionDir = path.resolve(path.dirname(__filename), "..");
const testsDir = path.join(actionDir, "tests");

const testFiles = fs
  .readdirSync(testsDir)
  .filter((name) => name.endsWith(".test.ts"))
  .sort()
  .map((name) => path.join("tests", name));

if (testFiles.length === 0) {
  throw new Error(`No *.test.ts files found in ${testsDir}`);
}

const require = createRequire(import.meta.url);
const tsxCli = require.resolve("tsx/cli");
const extraArgs = process.argv.slice(2);
const hasExplicitFiles = extraArgs.some((arg) => !arg.startsWith("-"));
const hasConcurrencyFlag = extraArgs.some((arg) =>
  arg.startsWith("--test-concurrency"),
);
const concurrencyArgs = hasConcurrencyFlag ? [] : ["--test-concurrency=1"];
const filesToRun = hasExplicitFiles ? [] : testFiles;

execFileSync(
  process.execPath,
  [tsxCli, "--test", ...concurrencyArgs, ...extraArgs, ...filesToRun],
  {
    cwd: actionDir,
    stdio: "inherit",
  },
);
