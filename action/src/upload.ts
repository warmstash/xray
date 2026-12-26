import { existsSync, readFileSync } from "node:fs";
import { constants as zlibConstants, zstdCompressSync } from "node:zlib";
import { assertHttpsUrl } from "./config";
import * as core from "./core";

export interface UploadReportOptions {
  reportJsonPath: string;
  serverUrl: string;
  oidcAudience: string;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  preMintedToken?: string | null;
}

export async function mintOidcToken(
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
  const url = assertHttpsUrl(reqUrl, "ACTIONS_ID_TOKEN_REQUEST_URL", env);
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
  const minted =
    typeof body.value === "string" && body.value.trim().length > 0
      ? body.value.trim()
      : null;
  if (minted) {
    core.setSecret(minted);
  }
  return minted;
}

function tryCompressZstd(raw: Buffer): Buffer | null {
  if (typeof zstdCompressSync !== "function") return null;
  try {
    const levelKey = (zlibConstants as { ZSTD_c_compressionLevel?: number })
      .ZSTD_c_compressionLevel;
    const out =
      typeof levelKey === "number"
        ? zstdCompressSync(raw, { params: { [levelKey]: 3 } })
        : zstdCompressSync(raw);
    return out.length > 0 && out.length < raw.length ? Buffer.from(out) : null;
  } catch {
    return null;
  }
}

export function isTelemetryDisabled(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const raw = (env["WARMSTASH_DISABLE_TELEMETRY"] ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes";
}

export type UploadStatus =
  | "uploaded"
  | "disabled"
  | "oidc_unavailable"
  | "http_error"
  | "error";

export async function uploadXrayReportDetailed(
  opts: UploadReportOptions,
): Promise<UploadStatus> {
  const env = opts.env ?? process.env;
  if (isTelemetryDisabled(env)) {
    core.info("xray: cloud upload skipped (disabled via WARMSTASH_DISABLE_TELEMETRY)");
    return "disabled";
  }
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 5000;
  const rawBase = opts.serverUrl.trim().replace(/\/+$/, "");
  if (!rawBase || !existsSync(opts.reportJsonPath)) {
    return "error";
  }
  let baseUrl: string;
  try {
    baseUrl = assertHttpsUrl(rawBase, "server-url", env)
      .toString()
      .replace(/\/+$/, "");
  } catch (err) {
    core.info(
      `xray: cloud upload skipped (${err instanceof Error ? err.message : String(err)})`,
    );
    return "error";
  }
  try {
    const token =
      opts.preMintedToken !== undefined
        ? opts.preMintedToken
        : await mintOidcToken(
            opts.oidcAudience,
            env,
            fetchImpl,
            Math.min(timeoutMs, 3000),
          );
    if (!token) {
      core.info(
        "xray: cloud upload skipped (OIDC token unavailable) — add permissions: { id-token: write } to aggregate runs at https://app.warmstash.com/xray",
      );
      return "oidc_unavailable";
    }
    const raw = readFileSync(opts.reportJsonPath);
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
      return "http_error";
    }
    core.info(
      "xray: report uploaded to WarmStash Cloud — view aggregated trends at https://app.warmstash.com/xray",
    );
    return "uploaded";
  } catch (err) {
    core.info(
      `xray: cloud upload skipped (${err instanceof Error ? err.message : String(err)})`,
    );
    return "error";
  }
}

export async function uploadXrayReport(
  opts: UploadReportOptions,
): Promise<boolean> {
  return (await uploadXrayReportDetailed(opts)) === "uploaded";
}
