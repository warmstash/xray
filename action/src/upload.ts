import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as core from "./core";

export interface UploadReportOptions {
  reportJsonPath: string;
  serverUrl: string;
  oidcAudience: string;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

async function mintOidcToken(
  audience: string,
  env: NodeJS.ProcessEnv,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<string | null> {
  const reqUrl = env["ACTIONS_ID_TOKEN_REQUEST_URL"]?.trim();
  const reqToken = env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]?.trim();
  if (!reqUrl || !reqToken) {
    return null;
  }
  const url = new URL(reqUrl);
  url.searchParams.set("audience", audience);
  const resp = await fetchImpl(url.toString(), {
    method: "GET",
    headers: {
      Authorization: `Bearer ${reqToken}`,
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) {
    return null;
  }
  const body = (await resp.json()) as { value?: string };
  return typeof body.value === "string" && body.value.trim().length > 0
    ? body.value.trim()
    : null;
}

function tryCompressZstd(raw: Buffer): Buffer | null {
  try {
    const out = execFileSync("zstd", ["-q", "-3", "--stdout"], {
      input: raw,
      timeout: 2000,
      maxBuffer: 4 * 1024 * 1024,
      stdio: ["pipe", "pipe", "ignore"],
    });
    return out.length > 0 && out.length < raw.length ? Buffer.from(out) : null;
  } catch {
    return null;
  }
}

export async function uploadXrayReport(
  opts: UploadReportOptions,
): Promise<boolean> {
  const env = opts.env ?? process.env;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 5000;
  const baseUrl = opts.serverUrl.trim().replace(/\/+$/, "");
  if (!baseUrl || !fs.existsSync(opts.reportJsonPath)) {
    return false;
  }
  try {
    const token = await mintOidcToken(
      opts.oidcAudience,
      env,
      fetchImpl,
      Math.min(timeoutMs, 3000),
    );
    if (!token) {
      core.info("xray: cloud upload skipped (OIDC token unavailable)");
      return false;
    }
    const raw = fs.readFileSync(opts.reportJsonPath);
    const compressed = tryCompressZstd(raw);
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };
    if (compressed) {
      headers["Content-Encoding"] = "zstd";
    }
    const payload = compressed ?? raw;
    const resp = await fetchImpl(`${baseUrl}/v1/ingest/xray`, {
      method: "POST",
      headers,
      body: new Uint8Array(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) {
      core.info(`xray: cloud upload skipped (HTTP ${resp.status})`);
      return false;
    }
    core.info("xray: report uploaded to WarmStash Cloud");
    return true;
  } catch (err) {
    core.info(
      `xray: cloud upload skipped (${err instanceof Error ? err.message : String(err)})`,
    );
    return false;
  }
}
