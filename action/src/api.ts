import { assertHttpsUrl } from "./binary";
import * as core from "./core";

export interface ApiStepRecord {
  number: number;
  name: string;
  status?: string;
  conclusion?: string;
  started_at?: string;
  completed_at?: string;
}

export interface ApiStepsInput {
  job_name?: string;
  runner_labels?: string[];
  runner_group?: string;
  steps: ApiStepRecord[];
}

export interface FetchJobStepsOptions {
  token: string;
  repository: string;
  runId: string;
  runAttempt?: string;
  runnerName?: string;
  preStartedAtMs?: number;
  apiBaseUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

interface RawJob {
  name?: string;
  runner_name?: string | null;
  runner_group_name?: string | null;
  labels?: string[] | null;
  status?: string;
  started_at?: string | null;
  steps?: Array<{
    number?: number;
    name?: string;
    status?: string | null;
    conclusion?: string | null;
    started_at?: string | null;
    completed_at?: string | null;
  }>;
}

/**
 * Performs at most one read-only GitHub Jobs API call to retrieve exact YAML step names.
 * Strictly fail-open: returns `null` on any error, non-2xx response, timeout, or bad payload.
 */
export async function fetchJobSteps(
  opts: FetchJobStepsOptions,
): Promise<ApiStepsInput | null> {
  if (!opts.token || !opts.repository || !opts.runId) {
    return null;
  }
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(opts.repository.trim())) {
    core.info("xray: skipping step-name overlay (invalid repository format)");
    return null;
  }
  core.setSecret(opts.token);
  const rawApiBase = (
    opts.apiBaseUrl ||
    process.env["GITHUB_API_URL"] ||
    "https://api.github.com"
  ).replace(/\/+$/, "");
  let apiBase: string;
  try {
    apiBase = assertHttpsUrl(rawApiBase, "GITHUB_API_URL")
      .toString()
      .replace(/\/+$/, "");
  } catch (err) {
    core.info(
      `xray: skipping step-name overlay (${err instanceof Error ? err.message : String(err)})`,
    );
    return null;
  }
  const suffix = opts.runAttempt
    ? `/runs/${encodeURIComponent(opts.runId)}/attempts/${encodeURIComponent(opts.runAttempt)}/jobs?per_page=100`
    : `/runs/${encodeURIComponent(opts.runId)}/jobs?per_page=100`;
  const url = `${apiBase}/repos/${opts.repository.trim()}/actions${suffix}`;
  const doFetch = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 3000;

  try {
    const resp = await doFetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${opts.token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "warmstash-xray/1",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) {
      core.info(`xray: skipping step-name overlay (Jobs API HTTP ${resp.status})`);
      return null;
    }
    const payload = (await resp.json()) as { jobs?: RawJob[] };
    const jobs = Array.isArray(payload.jobs) ? payload.jobs : [];
    const matched = matchJob(jobs, opts.runnerName, opts.preStartedAtMs);
    if (!matched || !Array.isArray(matched.steps)) {
      core.info("xray: Jobs API did not return a matching job; using local boundaries");
      return null;
    }
    const steps: ApiStepRecord[] = [];
    for (const s of matched.steps) {
      if (typeof s.number !== "number" || typeof s.name !== "string") {
        continue;
      }
      steps.push({
        number: s.number,
        name: s.name,
        status: s.status ?? undefined,
        conclusion: s.conclusion ?? undefined,
        started_at: s.started_at ?? undefined,
        completed_at: s.completed_at ?? undefined,
      });
    }
    const runnerLabels = Array.isArray(matched.labels)
      ? matched.labels.filter((l): l is string => typeof l === "string" && l.trim().length > 0)
      : [];
    const runnerGroup =
      typeof matched.runner_group_name === "string" && matched.runner_group_name.trim().length > 0
        ? matched.runner_group_name
        : undefined;
    return {
      job_name: matched.name,
      runner_labels: runnerLabels,
      runner_group: runnerGroup,
      steps,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    core.info(`xray: skipping step-name overlay (${msg})`);
    return null;
  }
}

function matchJob(
  jobs: RawJob[],
  runnerName: string | undefined,
  preStartedAtMs: number | undefined,
): RawJob | null {
  if (jobs.length === 0) {
    return null;
  }
  const byRunner = runnerName
    ? jobs.filter((j) => j.runner_name === runnerName)
    : [];
  const candidates = byRunner.length > 0 ? byRunner : jobs;
  if (candidates.length === 1) {
    return candidates[0] ?? null;
  }
  const inProgress = candidates.filter((j) => j.status === "in_progress");
  const pool = inProgress.length > 0 ? inProgress : candidates;
  if (!preStartedAtMs || pool.length === 1) {
    return pool[0] ?? null;
  }
  let best: RawJob | null = null;
  let bestDelta = Number.POSITIVE_INFINITY;
  for (const job of pool) {
    const started = job.started_at ? Date.parse(job.started_at) : Number.NaN;
    if (!Number.isFinite(started)) {
      continue;
    }
    const delta = Math.abs(started - preStartedAtMs);
    if (delta < bestDelta) {
      bestDelta = delta;
      best = job;
    }
  }
  return best ?? pool[0] ?? null;
}
