import * as http from "node:http";
import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { fetchJobSteps } from "../src/api";

function startServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        throw new Error("unexpected server address");
      }
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

describe("GitHub Jobs API step-name fetcher", () => {
  it("matches by runner_name and prefers in_progress job when runner is reused", async () => {
    let seenPath = "";
    const srv = await startServer((req, res) => {
      seenPath = req.url ?? "";
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jobs: [
            {
              name: "Old Job",
              runner_name: "runner-1",
              status: "completed",
              started_at: "2026-12-19T12:00:00Z",
              steps: [{ number: 1, name: "Old step" }],
            },
            {
              name: "Active Job",
              runner_name: "runner-1",
              runner_group_name: "Blacksmith Fleet",
              labels: ["blacksmith-4vcpu-ubuntu-2404"],
              status: "in_progress",
              started_at: "2026-12-19T12:05:00Z",
              steps: [
                { number: 1, name: "Set up job", conclusion: "success" },
                { number: 2, name: "Build", conclusion: "success" },
              ],
            },
            {
              name: "Other Runner",
              runner_name: "runner-2",
              status: "in_progress",
              steps: [{ number: 1, name: "Other" }],
            },
          ],
        }),
      );
    });
    try {
      const res = await fetchJobSteps({
        token: "ghs_test",
        repository: "warmstash/xray",
        runId: "99",
        runAttempt: "2",
        runnerName: "runner-1",
        apiBaseUrl: srv.url,
        timeoutMs: 1000,
      });
      assert.equal(seenPath, "/repos/warmstash/xray/actions/runs/99/attempts/2/jobs?per_page=100");
      assert.equal(res?.job_name, "Active Job");
      assert.equal(res?.runner_group, "Blacksmith Fleet");
      assert.deepEqual(res?.runner_labels, ["blacksmith-4vcpu-ubuntu-2404"]);
      assert.equal(res?.steps.length, 2);
      assert.equal(res?.steps[1]?.name, "Build");
    } finally {
      await srv.close();
    }
  });

  it("fails open cleanly on 403, 404, 500, and malformed JSON", async () => {
    for (const status of [403, 404, 500]) {
      const srv = await startServer((_req, res) => {
        res.writeHead(status);
        res.end("error");
      });
      try {
        const res = await fetchJobSteps({
          token: "ghs_test",
          repository: "warmstash/xray",
          runId: "1",
          apiBaseUrl: srv.url,
        });
        assert.equal(res, null);
      } finally {
        await srv.close();
      }
    }

    const bad = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{not valid json");
    });
    try {
      const res = await fetchJobSteps({
        token: "ghs_test",
        repository: "warmstash/xray",
        runId: "1",
        apiBaseUrl: bad.url,
      });
      assert.equal(res, null);
    } finally {
      await bad.close();
    }
  });

  it("aborts and returns null when API exceeds timeoutMs", async () => {
    const slow = await startServer((_req, res) => {
      setTimeout(() => {
        res.writeHead(200);
        res.end('{"jobs":[]}');
      }, 600);
    });
    try {
      const started = Date.now();
      const res = await fetchJobSteps({
        token: "ghs_test",
        repository: "warmstash/xray",
        runId: "1",
        apiBaseUrl: slow.url,
        timeoutMs: 120,
      });
      const elapsed = Date.now() - started;
      assert.equal(res, null);
      assert.ok(elapsed < 500, `expected fast timeout abort, took ${elapsed}ms`);
    } finally {
      await slow.close();
    }
  });
});
