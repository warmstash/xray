import * as core from "./core";
import { emitHardwareOutputs, runFallbackMain } from "./fallback";
import { readInitOutputs } from "./lifecycle-shared";

export function runMain(): void {
  try {
    if (core.getState("xray_disabled") === "true") {
      return;
    }
    const stateDir = core.getState("xray_state_dir");
    if (!stateDir) {
      return;
    }
    if (core.getState("xray_mode") === "fallback") {
      runFallbackMain(stateDir);
      return;
    }
    const init = readInitOutputs(stateDir);
    if (!init) {
      return;
    }
    emitHardwareOutputs(init);
    core.info(
      `xray: ${init.cpuModel} (${init.cpuCores} vCPU, ${init.cpuSkuKey}) · / on ${init.rootDisk} (${init.rootDiskTransport}) · kernel ${init.kernelVersion}`,
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    core.info(`xray: main failed open (${msg})`);
  }
}
