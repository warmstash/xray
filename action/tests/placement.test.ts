import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseCdnPlacementHeaders, probeCloudImds } from "../src/placement";

function mockResponse(body: string, status = 200): Response {
  return new Response(body, { status });
}

describe("placement IMDS & CDN header parsing", () => {
  it("parses validated Cloudflare CDN headers", () => {
    const parsed = parseCdnPlacementHeaders({
      "cf-ray": "94a1bc2d3e4f5678-iad",
      "x-warmstash-asn": "8075",
      "x-warmstash-country": "us",
    });
    assert.deepEqual(parsed, {
      cdnCfColo: "IAD",
      cdnAsn: 8075,
      cdnCountry: "US",
    });

    assert.deepEqual(
      parseCdnPlacementHeaders({
        "cf-ray": "invalid ray!",
        "x-warmstash-asn": "-42",
        "x-warmstash-country": "USA",
      }),
      {},
    );
  });

  it("skips network calls when DMI hint is null", async () => {
    let called = false;
    const res = await probeCloudImds({
      dmiHint: null,
      fetchImpl: (async () => {
        called = true;
        return mockResponse("");
      }) as typeof fetch,
    });
    assert.equal(res, null);
    assert.equal(called, false);
  });

  it("queries AWS IMDSv2 placement endpoints without touching IAM", async () => {
    const urls: string[] = [];
    const res = await probeCloudImds({
      dmiHint: "aws",
      fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        urls.push(url);
        assert.equal(init?.redirect, "error");
        if (url.endsWith("/latest/api/token")) {
          assert.equal(init?.method, "PUT");
          return mockResponse("tok-123");
        }
        if (url.endsWith("/latest/dynamic/instance-identity/document")) {
          return mockResponse(
            JSON.stringify({
              region: "us-east-1",
              availabilityZone: "us-east-1c",
              instanceType: "c7i.2xlarge",
            }),
          );
        }
        if (url.endsWith("/availability-zone-id")) {
          return mockResponse("use1-az2");
        }
        if (url.endsWith("/instance-life-cycle")) {
          return mockResponse("spot");
        }
        return mockResponse("", 404);
      }) as typeof fetch,
    });
    assert.deepEqual(res, {
      cloud_provider: "aws",
      region: "us-east-1",
      availability_zone: "us-east-1c",
      availability_zone_id: "use1-az2",
      instance_type: "c7i.2xlarge",
      capacity_type: "spot",
      region_source: "imds",
      confidence: "high",
      evidence: ["imds:aws-instance-identity"],
    });
    assert.ok(urls.every((u) => !u.includes("iam") && !u.includes("user-data")));
  });

  it("queries Azure compute metadata", async () => {
    const res = await probeCloudImds({
      dmiHint: "azure",
      fetchImpl: (async (_input, init) => {
        assert.equal(init?.redirect, "error");
        return mockResponse(
          JSON.stringify({
            location: "EastUS2",
            zone: "2",
            vmSize: "Standard_D4s_v5",
            priority: "Regular",
          }),
        );
      }) as typeof fetch,
    });
    assert.deepEqual(res, {
      cloud_provider: "azure",
      region: "eastus2",
      availability_zone: "2",
      instance_type: "Standard_D4s_v5",
      capacity_type: "on_demand",
      region_source: "imds",
      confidence: "high",
      evidence: ["imds:azure-compute"],
    });
  });

  it("strips GCP project IDs from zone and machineType", async () => {
    const res = await probeCloudImds({
      dmiHint: "gcp",
      fetchImpl: (async () =>
        mockResponse(
          JSON.stringify({
            zone: "projects/123456789012/zones/us-central1-a",
            machineType: "projects/123456789012/machineTypes/n2-standard-4",
            scheduling: { provisioningModel: "SPOT" },
          }),
        )) as typeof fetch,
    });
    assert.deepEqual(res, {
      cloud_provider: "gcp",
      region: "us-central1",
      availability_zone: "us-central1-a",
      instance_type: "n2-standard-4",
      capacity_type: "spot",
      region_source: "imds",
      confidence: "high",
      evidence: ["imds:gcp-instance"],
    });
    assert.ok(!JSON.stringify(res).includes("123456789012"));
  });

  it("supports OCI, Hetzner, DigitalOcean, and fails open on errors/redirects", async () => {
    const oci = await probeCloudImds({
      dmiHint: "oci",
      fetchImpl: (async () =>
        mockResponse(
          JSON.stringify({
            canonicalRegionName: "us-ashburn-1",
            availabilityDomain: "kWVD:US-ASHBURN-AD-1",
            shape: "VM.Standard.A1.Flex",
          }),
        )) as typeof fetch,
    });
    assert.equal(oci?.cloud_provider, "oci");
    assert.equal(oci?.region, "us-ashburn-1");
    assert.equal(oci?.availability_zone, "US-ASHBURN-AD-1");
    assert.equal(oci?.instance_type, "VM.Standard.A1.Flex");

    const hz = await probeCloudImds({
      dmiHint: "hetzner",
      fetchImpl: (async () => mockResponse("fsn1-dc14")) as typeof fetch,
    });
    assert.equal(hz?.region, "fsn1");
    assert.equal(hz?.availability_zone, "fsn1-dc14");

    const dig = await probeCloudImds({
      dmiHint: "digitalocean",
      fetchImpl: (async () => mockResponse("nyc3")) as typeof fetch,
    });
    assert.equal(dig?.region, "nyc3");

    const failed = await probeCloudImds({
      dmiHint: "aws",
      fetchImpl: (async () => {
        throw new Error("redirect rejected");
      }) as typeof fetch,
    });
    assert.equal(failed, null);
  });
});
