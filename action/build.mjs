import * as esbuild from "esbuild";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const actionDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(actionDir, "..");

const commonOptions = {
  bundle: true,
  platform: "node",
  target: "node20",
  format: "cjs",
  minify: true,
  treeShaking: true,
  metafile: true,
  logLevel: "info",
};

const TOTAL_BUDGET_BYTES = 61_440;

const entrypoints = [
  { entry: "src/pre.ts", outfile: "../dist/pre.js", maxBytes: 28_000 },
  { entry: "src/main.ts", outfile: "../dist/main.js", maxBytes: 12_000 },
  { entry: "src/post.ts", outfile: "../dist/post.js", maxBytes: 26_000 },
];

async function build() {
  fs.mkdirSync(path.join(repoRoot, "dist"), { recursive: true });
  const results = await Promise.all(
    entrypoints.map(({ entry, outfile }) =>
      esbuild.build({
        ...commonOptions,
        absWorkingDir: actionDir,
        entryPoints: [entry],
        outfile,
      }),
    ),
  );

  let totalBytes = 0;
  const budgetErrors = [];
  for (let i = 0; i < entrypoints.length; i++) {
    const ep = entrypoints[i];
    if (!ep) continue;
    const { outfile, maxBytes } = ep;
    const result = results[i];
    const absOut = path.resolve(actionDir, outfile);
    const contents = fs.readFileSync(absOut, "utf8");
    if (contents.includes("//# sourceMappingURL=")) {
      budgetErrors.push(`${outfile} unexpectedly contains an inline sourcemap`);
    }
    const bytes = Buffer.byteLength(contents, "utf8");
    totalBytes += bytes;
    console.log(
      `\n=== ${outfile}: ${bytes.toLocaleString("en-US")} bytes (budget: ${maxBytes.toLocaleString("en-US")} bytes) ===`,
    );
    if (bytes > maxBytes) {
      budgetErrors.push(
        `${outfile} size ${bytes.toLocaleString("en-US")} B exceeds budget ${maxBytes.toLocaleString("en-US")} B`,
      );
    }
    if (result?.metafile) {
      console.log(await esbuild.analyzeMetafile(result.metafile));
    }
  }
  console.log(
    `Total dist/*.js size: ${totalBytes.toLocaleString("en-US")} bytes (budget: ${TOTAL_BUDGET_BYTES.toLocaleString("en-US")} bytes)`,
  );
  if (totalBytes > TOTAL_BUDGET_BYTES) {
    budgetErrors.push(
      `Total dist/*.js size ${totalBytes.toLocaleString("en-US")} B exceeds budget ${TOTAL_BUDGET_BYTES.toLocaleString("en-US")} B`,
    );
  }
  if (budgetErrors.length > 0) {
    throw new Error(
      `Bundle budget check failed:\n- ${budgetErrors.join("\n- ")}`,
    );
  }
  console.log("Successfully bundled warmstash/xray Action entrypoints to dist/*.js");
}

build().catch((err) => {
  console.error("Build failed:", err);
  process.exit(1);
});
