import * as crypto from "node:crypto";
import * as fs from "node:fs";

export interface InputOptions {
  required?: boolean;
  trimWhitespace?: boolean;
}

function escapeData(s: string): string {
  return s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function escapeProperty(s: string): string {
  return s
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A")
    .replace(/:/g, "%3A")
    .replace(/,/g, "%2C");
}

function toCommandValue(input: unknown): string {
  if (input === null || input === undefined) {
    return "";
  }
  return typeof input === "string" ? input : JSON.stringify(input);
}

function prepareKeyValueMessage(key: string, value: unknown): string {
  if (/[\r\n=]|<</.test(key)) {
    throw new Error(`Invalid key name for workflow file command: "${key}"`);
  }
  const convertedValue = toCommandValue(value);
  let delimiter = `ghadelimiter_${crypto.randomBytes(16).toString("hex")}`;
  while (convertedValue.includes(delimiter)) {
    delimiter = `ghadelimiter_${crypto.randomBytes(16).toString("hex")}`;
  }
  return `${key}<<${delimiter}\n${convertedValue}\n${delimiter}\n`;
}

export function getInput(name: string, options?: InputOptions): string {
  const envName = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const val = process.env[envName] ?? "";
  if (options?.required && !val) {
    throw new Error(`Input required and not supplied: ${name}`);
  }
  return options?.trimWhitespace === false ? val : val.trim();
}

export function info(message: string): void {
  const safe = String(message)
    .replace(/\r?\n/g, " ")
    .replace(/::/g, ":\u200b:");
  process.stdout.write(`${safe}\n`);
}

export function warning(message: string | Error): void {
  const msg = message instanceof Error ? message.message : message;
  process.stdout.write(`::warning::${escapeData(msg)}\n`);
}

export function debug(message: string): void {
  if (process.env["RUNNER_DEBUG"] === "1") {
    process.stdout.write(`::debug::${escapeData(message)}\n`);
  }
}

export function setSecret(secret: string): void {
  if (!secret) {
    return;
  }
  process.stdout.write(`::add-mask::${escapeData(secret)}\n`);
}

export function getState(name: string): string {
  return process.env[`STATE_${name}`] ?? "";
}

export function saveState(name: string, value: unknown): void {
  const strVal = toCommandValue(value);
  process.env[`STATE_${name}`] = strVal;
  const filePath = process.env["GITHUB_STATE"];
  if (filePath) {
    fs.appendFileSync(filePath, prepareKeyValueMessage(name, strVal), "utf8");
  } else {
    process.stdout.write(
      `::save-state name=${escapeProperty(name)}::${escapeData(strVal)}\n`,
    );
  }
}

export function setOutput(name: string, value: unknown): void {
  const strVal = toCommandValue(value);
  const filePath = process.env["GITHUB_OUTPUT"];
  if (filePath) {
    fs.appendFileSync(filePath, prepareKeyValueMessage(name, strVal), "utf8");
  } else {
    process.stdout.write(
      `::set-output name=${escapeProperty(name)}::${escapeData(strVal)}\n`,
    );
  }
}

export function appendSummary(markdown: string): void {
  const summaryPath = process.env["GITHUB_STEP_SUMMARY"];
  if (!summaryPath) {
    return;
  }
  const suffix = markdown.endsWith("\n") ? "" : "\n";
  fs.appendFileSync(summaryPath, `${markdown}${suffix}`, "utf8");
}

export function exportVariable(name: string, value: string): void {
  process.env[name] = value;
  const envFile = process.env["GITHUB_ENV"];
  if (envFile) {
    fs.appendFileSync(envFile, prepareKeyValueMessage(name, value), "utf8");
  }
}

export function addPath(dir: string): void {
  if (!dir) {
    return;
  }
  if (/[\r\n\0]/.test(dir)) {
    throw new Error("addPath directory contains forbidden control character");
  }
  const sep = process.platform === "win32" ? ";" : ":";
  const cur = process.env["PATH"] ?? "";
  if (!cur.split(sep).includes(dir)) {
    process.env["PATH"] = cur ? `${dir}${sep}${cur}` : dir;
  }
  const pathFile = process.env["GITHUB_PATH"];
  if (pathFile) {
    fs.appendFileSync(pathFile, `${dir}\n`, "utf8");
  }
}
