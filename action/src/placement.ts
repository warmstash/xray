import * as fs from "node:fs";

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
    return fs.readFileSync(filePath, "utf8").trim().toLowerCase();
  } catch {
    return "";
  }
}

export function detectLocalCloudHint(): LocalCloudHint | null {
  if (process.platform !== "linux") {
    return null;
  }
  const sysVendor = readTrimmed("/sys/class/dmi/id/sys_vendor");
  const productName = readTrimmed("/sys/class/dmi/id/product_name");
  const biosVersion = readTrimmed("/sys/class/dmi/id/bios_version");
  const assetTag = readTrimmed("/sys/class/dmi/id/chassis_asset_tag");
  const kernel = readTrimmed("/proc/sys/kernel/osrelease");
  const combined = `${sysVendor} ${productName} ${biosVersion} ${assetTag} ${kernel}`;

  if (
    assetTag.includes("7783-7084-3265-9085-8269-3286-77") ||
    combined.includes("microsoft corporation") ||
    combined.includes("-azure")
  ) {
    return "azure";
  }
  if (
    combined.includes("amazon ec2") ||
    combined.includes("amazon") ||
    combined.includes("-aws") ||
    combined.includes("amzn")
  ) {
    return "aws";
  }
  if (
    combined.includes("google compute engine") ||
    combined.includes("google") ||
    combined.includes("-gcp") ||
    combined.includes("-gke")
  ) {
    return "gcp";
  }
  if (
    combined.includes("oraclecloud.com") ||
    combined.includes("oracle") ||
    combined.includes("-oracle")
  ) {
    return "oci";
  }
  if (combined.includes("hetzner")) {
    return "hetzner";
  }
  if (combined.includes("digitalocean")) {
    return "digitalocean";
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
  if (!hint) {
    return null;
  }
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = Math.max(10, Math.min(500, opts.timeoutMs ?? 150));
  const signal = AbortSignal.timeout(timeoutMs);

  try {
    switch (hint) {
      case "aws": {
        const token = await fetchText(
          fetchImpl,
          `${IMDS_BASE}/latest/api/token`,
          {
            method: "PUT",
            headers: { "X-aws-ec2-metadata-token-ttl-seconds": "30" },
          },
          signal,
        );
        if (!token) return null;
        const headers = { "X-aws-ec2-metadata-token": token };
        const doc = await fetchJson<{
          region?: string;
          availabilityZone?: string;
          instanceType?: string;
        }>(
          fetchImpl,
          `${IMDS_BASE}/latest/dynamic/instance-identity/document`,
          { method: "GET", headers },
          signal,
        );
        if (!doc) return null;
        const region = cleanToken(doc.region);
        const zone = cleanToken(doc.availabilityZone);
        const instanceType = cleanToken(doc.instanceType);
        const [zoneIdRaw, lifeRaw] = await Promise.all([
          fetchText(
            fetchImpl,
            `${IMDS_BASE}/latest/meta-data/placement/availability-zone-id`,
            { method: "GET", headers },
            signal,
          ).catch(() => null),
          fetchText(
            fetchImpl,
            `${IMDS_BASE}/latest/meta-data/instance-life-cycle`,
            { method: "GET", headers },
            signal,
          ).catch(() => null),
        ]);
        const availabilityZoneId = cleanToken(zoneIdRaw);
        const capacityType = normalizeCapacity(lifeRaw);
        if (!region && !zone && !instanceType) return null;
        return {
          cloud_provider: "aws",
          region,
          availability_zone: zone,
          availability_zone_id: availabilityZoneId,
          instance_type: instanceType,
          capacity_type: capacityType,
          region_source: "imds",
          confidence: "high",
          evidence: ["imds:aws-instance-identity"],
        };
      }
      case "azure": {
        const doc = await fetchJson<{
          location?: string;
          zone?: string;
          vmSize?: string;
          priority?: string;
        }>(
          fetchImpl,
          `${IMDS_BASE}/metadata/instance/compute?api-version=2021-02-01`,
          { method: "GET", headers: { Metadata: "true" } },
          signal,
        );
        if (!doc) return null;
        const region = cleanToken(doc.location)?.toLowerCase();
        const zone = cleanToken(doc.zone);
        const instanceType = cleanToken(doc.vmSize);
        const capacityType = normalizeCapacity(doc.priority);
        if (!region && !zone && !instanceType) return null;
        return {
          cloud_provider: "azure",
          region,
          availability_zone: zone,
          instance_type: instanceType,
          capacity_type: capacityType,
          region_source: "imds",
          confidence: "high",
          evidence: ["imds:azure-compute"],
        };
      }
      case "gcp": {
        const doc = await fetchJson<{
          zone?: string;
          machineType?: string;
          scheduling?: { provisioningModel?: string; preemptible?: string };
        }>(
          fetchImpl,
          `${IMDS_BASE}/computeMetadata/v1/instance/?recursive=true`,
          { method: "GET", headers: { "Metadata-Flavor": "Google" } },
          signal,
        );
        if (!doc) return null;
        const zone = stripGcpZone(doc.zone);
        const region = regionFromZone(zone);
        const instanceType = stripGcpZone(doc.machineType);
        const capacityType =
          normalizeCapacity(doc.scheduling?.provisioningModel) ??
          (doc.scheduling?.preemptible?.toLowerCase() === "true"
            ? "spot"
            : undefined);
        if (!zone && !region && !instanceType) return null;
        return {
          cloud_provider: "gcp",
          region,
          availability_zone: zone,
          instance_type: instanceType,
          capacity_type: capacityType,
          region_source: "imds",
          confidence: "high",
          evidence: ["imds:gcp-instance"],
        };
      }
      case "oci": {
        const doc = await fetchJson<{
          region?: string;
          canonicalRegionName?: string;
          availabilityDomain?: string;
          shape?: string;
        }>(
          fetchImpl,
          `${IMDS_BASE}/opc/v2/instance/`,
          { method: "GET", headers: { Authorization: "Bearer Oracle" } },
          signal,
        );
        if (!doc) return null;
        const region = cleanToken(doc.canonicalRegionName ?? doc.region);
        const rawAd = typeof doc.availabilityDomain === "string"
          ? doc.availabilityDomain.split(":").pop()
          : undefined;
        const zone = cleanToken(rawAd);
        const instanceType = cleanToken(doc.shape);
        if (!region && !zone && !instanceType) return null;
        return {
          cloud_provider: "oci",
          region,
          availability_zone: zone,
          instance_type: instanceType,
          region_source: "imds",
          confidence: "high",
          evidence: ["imds:oci-instance"],
        };
      }
      case "hetzner": {
        const rawZone = await fetchText(
          fetchImpl,
          `${IMDS_BASE}/hetzner/v1/metadata/availability-zone`,
          { method: "GET" },
          signal,
        );
        const zone = cleanToken(rawZone);
        if (!zone) return null;
        const region = regionFromZone(zone) ?? cleanToken(zone.split("-")[0]);
        return {
          cloud_provider: "hetzner",
          region,
          availability_zone: zone,
          region_source: "imds",
          confidence: "high",
          evidence: ["imds:hetzner-az"],
        };
      }
      case "digitalocean": {
        const rawRegion = await fetchText(
          fetchImpl,
          `${IMDS_BASE}/metadata/v1/region`,
          { method: "GET" },
          signal,
        );
        const region = cleanToken(rawRegion)?.toLowerCase();
        if (!region) return null;
        return {
          cloud_provider: "digitalocean",
          region,
          region_source: "imds",
          confidence: "high",
          evidence: ["imds:do-region"],
        };
      }
      default:
        return null;
    }
  } catch {
    return null;
  }
}
