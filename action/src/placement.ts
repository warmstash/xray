import { readFileSync } from "node:fs";

export type LocalCloudHint =
  | "aws"
  | "azure"
  | "gcp"
  | "oci"
  | "hetzner"
  | "digitalocean";

export interface MachinePlacementHint {
  cloud_provider?: string;
  region?: string;
  availability_zone?: string;
  availability_zone_id?: string;
  instance_type?: string;
  capacity_type?: string;
  region_source?: string;
  confidence?: string;
  evidence?: string[];
}

export interface PassiveRttHint {
  target: string;
  dns_ms?: number;
  ttfb_ms: number;
  total_ms: number;
}

export interface PlacementHintsPayload {
  imds?: MachinePlacementHint;
  cdn_cf_colo?: string;
  cdn_asn?: number;
  cdn_country?: string;
  passive_rtts?: PassiveRttHint[];
}

const SAFE_TOKEN_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/;
const SAFE_COLO_RE = /^[^-]+-([A-Za-z]{3,8})$/;
const SAFE_COUNTRY_RE = /^[A-Za-z]{2}$/;
const IMDS_BASE = "http://169.254.169.254";

function cleanToken(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  return SAFE_TOKEN_RE.test(trimmed) ? trimmed : undefined;
}

function readTrimmed(filePath: string): string {
  try {
    return readFileSync(filePath, "utf8").trim().toLowerCase();
  } catch {
    return "";
  }
}

export function detectLocalCloudHint(): LocalCloudHint | null {
  if (process.platform !== "linux") return null;
  const sys = (name: string) => readTrimmed(`/sys/class/dmi/id/${name}`);
  const assetTag = sys("chassis_asset_tag");
  const combined = `${sys("sys_vendor")} ${sys("product_name")} ${sys("bios_version")} ${assetTag} ${readTrimmed("/proc/sys/kernel/osrelease")}`;
  const rules: Array<[LocalCloudHint, string[]]> = [
    ["azure", ["7783-7084-3265-9085-8269-3286-77", "microsoft corporation", "-azure"]],
    ["aws", ["amazon ec2", "amazon", "-aws", "amzn"]],
    ["gcp", ["google compute engine", "google", "-gcp", "-gke"]],
    ["oci", ["oraclecloud.com", "oracle", "-oracle"]],
    ["hetzner", ["hetzner"]],
    ["digitalocean", ["digitalocean"]],
  ];
  for (const [provider, needles] of rules) {
    if (needles.some((n) => (n.startsWith("7783") ? assetTag : combined).includes(n))) {
      return provider;
    }
  }
  return null;
}

export interface CdnPlacementHeaders {
  cdnCfColo?: string;
  cdnAsn?: number;
  cdnCountry?: string;
}

export function parseCdnPlacementHeaders(
  headers: Record<string, string | string[] | undefined>,
): CdnPlacementHeaders {
  const get = (name: string): string | undefined => {
    const val = headers[name] ?? headers[name.toLowerCase()];
    const first = Array.isArray(val) ? val[0] : val;
    return first?.trim() || undefined;
  };
  const out: CdnPlacementHeaders = {};
  const ray = get("cf-ray");
  if (ray) {
    const match = SAFE_COLO_RE.exec(ray);
    if (match?.[1]) {
      out.cdnCfColo = match[1].toUpperCase();
    }
  }
  const asnRaw = get("x-warmstash-asn");
  if (asnRaw && /^\d+$/.test(asnRaw)) {
    const parsed = Number.parseInt(asnRaw, 10);
    if (Number.isSafeInteger(parsed) && parsed > 0) {
      out.cdnAsn = parsed;
    }
  }
  const country = get("x-warmstash-country");
  if (country && SAFE_COUNTRY_RE.test(country)) {
    out.cdnCountry = country.toUpperCase();
  }
  return out;
}

function stripGcpZone(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const parts = raw.trim().split("/");
  return cleanToken(parts[parts.length - 1]);
}

function regionFromZone(zone: string | undefined): string | undefined {
  if (!zone) return undefined;
  // AWS/GCP/Hetzner style: us-east-1a -> us-east-1, europe-west4-a -> europe-west4, fsn1-dc14 -> fsn1
  const hetzner = /^([a-z]{3}\d+)-dc\d+$/i.exec(zone);
  if (hetzner?.[1]) return hetzner[1].toLowerCase();
  const gcp = /^([a-z]+-[a-z]+\d+)-[a-z]$/i.exec(zone);
  if (gcp?.[1]) return gcp[1].toLowerCase();
  const aws = /^([a-z]{2}-[a-z-]+-\d+)[a-z]$/i.exec(zone);
  if (aws?.[1]) return aws[1].toLowerCase();
  return undefined;
}

function normalizeCapacity(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const low = raw.trim().toLowerCase();
  if (low === "spot" || low === "preemptible") return "spot";
  if (low === "on-demand" || low === "regular" || low === "standard") {
    return "on_demand";
  }
  return undefined;
}

async function fetchText(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  signal: AbortSignal,
): Promise<string | null> {
  const resp = await fetchImpl(url, {
    ...init,
    redirect: "error",
    signal,
  });
  if (!resp.ok) return null;
  const text = await resp.text();
  return text.length <= 16_384 ? text.trim() : null;
}

async function fetchJson<T>(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  signal: AbortSignal,
): Promise<T | null> {
  const text = await fetchText(fetchImpl, url, init, signal);
  if (!text) return null;
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

export interface ProbeCloudImdsOptions {
  dmiHint?: LocalCloudHint | string | null;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

function buildImdsHint(
  cloud_provider: string,
  evidenceTag: string,
  fields: Omit<MachinePlacementHint, "cloud_provider" | "region_source" | "confidence" | "evidence">,
): MachinePlacementHint | null {
  if (!fields.region && !fields.availability_zone && !fields.instance_type) return null;
  const out: MachinePlacementHint = {
    cloud_provider,
    region_source: "imds",
    confidence: "high",
    evidence: [evidenceTag],
  };
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined) (out as Record<string, unknown>)[k] = v;
  }
  return out;
}

/**
 * Performs at most one bounded, DMI-targeted link-local cloud placement lookup.
 * Strictly reads instance/region/zone/SKU fields only — never IAM credentials or user-data.
 * Fails open to `null` on any timeout, redirect, error, or unrecognized DMI vendor.
 */
export async function probeCloudImds(
  opts: ProbeCloudImdsOptions = {},
): Promise<MachinePlacementHint | null> {
  const hint =
    opts.dmiHint === undefined
      ? detectLocalCloudHint()
      : (opts.dmiHint?.trim().toLowerCase() ?? null);
  if (!hint) return null;
  const f = opts.fetchImpl ?? fetch;
  const signal = AbortSignal.timeout(Math.max(10, Math.min(500, opts.timeoutMs ?? 150)));
  const getText = (p: string, headers?: Record<string, string>) =>
    fetchText(f, `${IMDS_BASE}${p}`, { method: "GET", headers }, signal);
  const getJson = <T,>(p: string, headers?: Record<string, string>) =>
    fetchJson<T>(f, `${IMDS_BASE}${p}`, { method: "GET", headers }, signal);

  try {
    switch (hint) {
      case "aws": {
        const token = await fetchText(
          f,
          `${IMDS_BASE}/latest/api/token`,
          { method: "PUT", headers: { "X-aws-ec2-metadata-token-ttl-seconds": "30" } },
          signal,
        );
        if (!token) return null;
        const h = { "X-aws-ec2-metadata-token": token };
        const doc = await getJson<{
          region?: string;
          availabilityZone?: string;
          instanceType?: string;
        }>("/latest/dynamic/instance-identity/document", h);
        if (!doc) return null;
        const [zoneIdRaw, lifeRaw] = await Promise.all([
          getText("/latest/meta-data/placement/availability-zone-id", h).catch(() => null),
          getText("/latest/meta-data/instance-life-cycle", h).catch(() => null),
        ]);
        return buildImdsHint("aws", "imds:aws-instance-identity", {
          region: cleanToken(doc.region),
          availability_zone: cleanToken(doc.availabilityZone),
          availability_zone_id: cleanToken(zoneIdRaw),
          instance_type: cleanToken(doc.instanceType),
          capacity_type: normalizeCapacity(lifeRaw),
        });
      }
      case "azure": {
        const doc = await getJson<{
          location?: string;
          zone?: string;
          vmSize?: string;
          priority?: string;
        }>("/metadata/instance/compute?api-version=2021-02-01", { Metadata: "true" });
        return doc
          ? buildImdsHint("azure", "imds:azure-compute", {
              region: cleanToken(doc.location)?.toLowerCase(),
              availability_zone: cleanToken(doc.zone),
              instance_type: cleanToken(doc.vmSize),
              capacity_type: normalizeCapacity(doc.priority),
            })
          : null;
      }
      case "gcp": {
        const doc = await getJson<{
          zone?: string;
          machineType?: string;
          scheduling?: { provisioningModel?: string; preemptible?: string };
        }>("/computeMetadata/v1/instance/?recursive=true", { "Metadata-Flavor": "Google" });
        if (!doc) return null;
        const zone = stripGcpZone(doc.zone);
        return buildImdsHint("gcp", "imds:gcp-instance", {
          region: regionFromZone(zone),
          availability_zone: zone,
          instance_type: stripGcpZone(doc.machineType),
          capacity_type:
            normalizeCapacity(doc.scheduling?.provisioningModel) ??
            (doc.scheduling?.preemptible?.toLowerCase() === "true" ? "spot" : undefined),
        });
      }
      case "oci": {
        const doc = await getJson<{
          region?: string;
          canonicalRegionName?: string;
          availabilityDomain?: string;
          shape?: string;
        }>("/opc/v2/instance/", { Authorization: "Bearer Oracle" });
        if (!doc) return null;
        return buildImdsHint("oci", "imds:oci-instance", {
          region: cleanToken(doc.canonicalRegionName ?? doc.region),
          availability_zone: cleanToken(
            typeof doc.availabilityDomain === "string"
              ? doc.availabilityDomain.split(":").pop()
              : undefined,
          ),
          instance_type: cleanToken(doc.shape),
        });
      }
      case "hetzner": {
        const zone = cleanToken(await getText("/hetzner/v1/metadata/availability-zone"));
        return zone
          ? buildImdsHint("hetzner", "imds:hetzner-az", {
              region: regionFromZone(zone) ?? cleanToken(zone.split("-")[0]),
              availability_zone: zone,
            })
          : null;
      }
      case "digitalocean": {
        const region = cleanToken(await getText("/metadata/v1/region"))?.toLowerCase();
        return region ? buildImdsHint("digitalocean", "imds:do-region", { region }) : null;
      }
      default:
        return null;
    }
  } catch {
    return null;
  }
}
