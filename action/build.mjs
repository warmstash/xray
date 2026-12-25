import * as esbuild from "esbuild";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const actionDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(actionDir, "..");

const TOTAL_BUDGET_BYTES = 48_000;
const BUNDLE_OUTFILE = "../dist/bundle.js";

const shims = [
  { outfile: "../dist/pre.js", content: 'void require("./bundle.js").runPre();\n' },
  { outfile: "../dist/main.js", content: 'require("./bundle.js").runMain();\n' },
  { outfile: "../dist/post.js", content: 'void require("./bundle.js").runPost();\n' },
];

async function build() {
  fs.mkdirSync(path.join(repoRoot, "dist"), { recursive: true });
  const result = await esbuild.build({
    bundle: true,
    platform: "node",
    target: "node24",
    format: "cjs",
    minify: true,
    treeShaking: true,
    metafile: true,
    logLevel: "info",
    absWorkingDir: actionDir,
    entryPoints: ["src/bundle.ts"],
    outfile: BUNDLE_OUTFILE,
  });

  for (const shim of shims) {
    fs.writeFileSync(path.resolve(actionDir, shim.outfile), shim.content, "utf8");
  }

  let totalBytes = 0;
  const budgetErrors = [];
  for (const outfile of [BUNDLE_OUTFILE, ...shims.map((s) => s.outfile)]) {
    const absOut = path.resolve(actionDir, outfile);
    const contents = fs.readFileSync(absOut, "utf8");
    if (contents.includes("//# sourceMappingURL=")) {
      budgetErrors.push(`${outfile} unexpectedly contains an inline sourcemap`);
    }
    const bytes = Buffer.byteLength(contents, "utf8");
    totalBytes += bytes;
    console.log(`=== ${outfile}: ${bytes.toLocaleString("en-US")} bytes ===`);
  }
  if (result.metafile) {
    console.log(await esbuild.analyzeMetafile(result.metafile));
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
