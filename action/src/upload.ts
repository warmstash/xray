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

export const XRAY_APP_URL = "https://app.warmstash.com/xray";

export type UploadStatus =
  | "uploaded"
  | "uploaded_unverified"
  | "disabled"
  | "oidc_unavailable"
  | "http_error"
  | "error";

const skip = (reason: string) => core.info(`xray: cloud upload skipped (${reason})`);

export async function uploadXrayReportDetailed(
  opts: UploadReportOptions,
): Promise<UploadStatus> {
  const env = opts.env ?? process.env;
  if (isTelemetryDisabled(env)) {
    skip("disabled via WARMSTASH_DISABLE_TELEMETRY");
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
    skip(err instanceof Error ? err.message : String(err));
    return "error";
  }
  let token: string | null = null;
  try {
    token =
      opts.preMintedToken !== undefined
        ? opts.preMintedToken
        : await mintOidcToken(
            opts.oidcAudience,
            env,
            fetchImpl,
            Math.min(timeoutMs, 3000),
          );
    const raw = readFileSync(opts.reportJsonPath);
    const compressed = tryCompressZstd(raw);
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (compressed) {
      headers["Content-Encoding"] = "zstd";
    }
    let path = "/v1/ingest/xray/unverified";
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
      path = "/v1/ingest/xray";
    } else {
      for (const [k, h] of [
        ["GITHUB_REPOSITORY_OWNER_ID", "X-Warmstash-Owner-Id"],
        ["GITHUB_REPOSITORY_ID", "X-Warmstash-Repo-Id"],
        ["GITHUB_REPOSITORY", "X-Warmstash-Repository"],
      ] as const) {
        const v = env[k]?.trim();
        if (v) headers[h] = v;
      }
    }
    const resp = await fetchImpl(`${baseUrl}${path}`, {
      method: "POST",
      headers,
      body: new Uint8Array(compressed ?? raw),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) {
      skip(`HTTP ${resp.status}`);
      return token ? "http_error" : "oidc_unavailable";
    }
    if (token) {
      core.info(`xray: report uploaded — ${XRAY_APP_URL}`);
      return "uploaded";
    }
    core.info(`xray: uploaded (unverified) — add id-token: write for ${XRAY_APP_URL}`);
    return "uploaded_unverified";
  } catch (err) {
    skip(err instanceof Error ? err.message : String(err));
    return token ? "error" : "oidc_unavailable";
  }
}

export async function uploadXrayReport(
  opts: UploadReportOptions,
): Promise<boolean> {
  const status = await uploadXrayReportDetailed(opts);
  return status === "uploaded" || status === "uploaded_unverified";
}
