import { assertHttpsUrl } from "./config";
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
  job_id?: number;
  job_html_url?: string;
  runner_id?: number;
  runner_group_id?: number;
  created_at?: string;
  started_at?: string;
  head_sha?: string;
  head_branch?: string;
  workflow_job_count?: number;
  workflow_failed_jobs?: number;
  workflow_earliest_start_ms?: number;
  workflow_latest_end_ms?: number;
  runner_labels?: string[];
  runner_group?: string;
  steps: ApiStepRecord[];
}

export interface FetchJobStepsResult {
  data: ApiStepsInput;
  rttMs: number;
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
  id?: number;
  html_url?: string | null;
  name?: string;
  runner_id?: number | null;
  runner_name?: string | null;
  runner_group_id?: number | null;
  runner_group_name?: string | null;
  labels?: string[] | null;
  status?: string;
  conclusion?: string | null;
  created_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  head_sha?: string | null;
  head_branch?: string | null;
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
 * Performs at most one read-only GitHub Jobs API call to retrieve exact YAML step names
 * plus job/runner/queue/sibling workflow metadata and passive HTTP RTT.
 * Strictly fail-open: returns `null` on any error, non-2xx response, timeout, or bad payload.
 */
export async function fetchJobStepsWithMeta(
  opts: FetchJobStepsOptions,
): Promise<FetchJobStepsResult | null> {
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

  const startedAt = Date.now();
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
    const rttMs = Math.max(0, Date.now() - startedAt);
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
    let workflowFailedJobs = 0;
    let earliestStartMs = Number.POSITIVE_INFINITY;
    let latestEndMs = 0;
    for (const j of jobs) {
      if (j.conclusion === "failure") {
        workflowFailedJobs += 1;
      }
      const sMs = j.started_at ? Date.parse(j.started_at) : Number.NaN;
      if (Number.isFinite(sMs) && sMs < earliestStartMs) {
        earliestStartMs = sMs;
      }
      const cMs = j.completed_at ? Date.parse(j.completed_at) : Number.NaN;
      if (Number.isFinite(cMs) && cMs > latestEndMs) {
        latestEndMs = cMs;
      }
    }
    const data: ApiStepsInput = {
      job_name: matched.name,
      workflow_job_count: jobs.length,
      workflow_failed_jobs: workflowFailedJobs,
      runner_labels: runnerLabels,
      runner_group: runnerGroup,
      steps,
    };
    if (typeof matched.id === "number") data.job_id = matched.id;
    if (matched.html_url) data.job_html_url = matched.html_url;
    if (typeof matched.runner_id === "number") data.runner_id = matched.runner_id;
    if (typeof matched.runner_group_id === "number") data.runner_group_id = matched.runner_group_id;
    if (matched.created_at) data.created_at = matched.created_at;
    if (matched.started_at) data.started_at = matched.started_at;
    if (matched.head_sha) data.head_sha = matched.head_sha;
    if (matched.head_branch) data.head_branch = matched.head_branch;
    if (Number.isFinite(earliestStartMs)) data.workflow_earliest_start_ms = earliestStartMs;
    if (latestEndMs > 0) data.workflow_latest_end_ms = latestEndMs;
    return { data, rttMs };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    core.info(`xray: skipping step-name overlay (${msg})`);
    return null;
  }
}

export async function fetchJobSteps(
  opts: FetchJobStepsOptions,
): Promise<ApiStepsInput | null> {
  const res = await fetchJobStepsWithMeta(opts);
  return res?.data ?? null;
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
