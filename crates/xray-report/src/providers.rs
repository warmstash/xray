//! Deterministic multi-provider GitHub Actions runner detection.
//!
//! Classifies execution across GitHub-hosted, third-party managed fleets (Blacksmith, Namespace,
//! RunsOn, WarpBuild, BuildJet, Ubicloud, Depot, Tenki, Cirrus), and cloud self-hosted fleets
//! strictly from safe metadata signals (annotations, Jobs API labels, allowlisted env-key presence,
//! runner name, `RUNNER_ENVIRONMENT`, and DMI/hypervisor hints).

use std::collections::BTreeMap;

use xray_protocol::{HardwareFingerprint, MachinePlacement, PlacementHintsInput};

/// Detected runner provider identity with confidence and safe provenance tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerProviderDetection {
    pub provider: String,
    pub confidence: String,
    pub evidence: Vec<String>,
}

/// Inputs used to detect the runner provider for a job report.
#[derive(Debug)]
pub struct ProviderDetectInput<'a> {
    pub annotations: &'a BTreeMap<String, String>,
    pub runner_labels: &'a [String],
    pub provider_env_hints: &'a [String],
    pub runner_name: Option<&'a str>,
    pub runner_environment: Option<&'a str>,
    pub hardware: &'a HardwareFingerprint,
}

/// Detects the runner provider according to deterministic precedence.
///
/// Returns `None` when all explicit runner-identity inputs (`annotations`, `runner_labels`,
/// `provider_env_hints`, `runner_name`, and `runner_environment`) are absent so legacy/minimal
/// fixtures without runner metadata stay untouched.
#[must_use]
pub fn detect_runner_provider(input: &ProviderDetectInput<'_>) -> Option<RunnerProviderDetection> {
    let has_annotation = input.annotations.contains_key("runner_provider")
        || input.annotations.contains_key("provider");
    let has_runner_env = input
        .runner_environment
        .is_some_and(|v| !v.trim().is_empty());
    let has_runner_name = input.runner_name.is_some_and(|v| !v.trim().is_empty());

    if !has_annotation
        && input.runner_labels.is_empty()
        && input.provider_env_hints.is_empty()
        && !has_runner_name
        && !has_runner_env
    {
        return None;
    }

    let mut evidence = Vec::new();

    // 1. Explicit annotation override (`runner_provider` or `provider`).
    for key in ["runner_provider", "provider"] {
        if let Some(raw) = input.annotations.get(key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let provider = normalize_provider_id(trimmed);
                evidence.push(format!("annotation:{key}={trimmed}"));
                return Some(RunnerProviderDetection {
                    provider,
                    confidence: "high".to_string(),
                    evidence,
                });
            }
        }
    }

    // 2. Jobs API `runner_labels` patterns.
    let mut has_self_hosted_label = input
        .runner_environment
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("self-hosted"));
    let mut standard_gh_label: Option<&str> = None;
    for label in input.runner_labels {
        let low = label.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        if low == "self-hosted" {
            has_self_hosted_label = true;
            continue;
        }
        if let Some(provider) = match_third_party_token(&low) {
            evidence.push(format!("label:{label}"));
            return Some(RunnerProviderDetection {
                provider: provider.to_string(),
                confidence: "high".to_string(),
                evidence,
            });
        }
        if standard_gh_label.is_none() && is_standard_github_label(&low) {
            standard_gh_label = Some(label.as_str());
        }
    }
    if let Some(gh_label) = standard_gh_label {
        if !has_self_hosted_label {
            evidence.push(format!("label:{gh_label}"));
            return Some(RunnerProviderDetection {
                provider: "github-hosted".to_string(),
                confidence: "high".to_string(),
                evidence,
            });
        }
    }

    // 3. Allowlisted env-key presence hints (`env_key:<KEY>`, NEVER secret values).
    for hint in input.provider_env_hints {
        let trimmed = hint.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key_only = trimmed.strip_prefix("env_key:").unwrap_or(trimmed);
        if let Some(provider) = match_env_key_provider(key_only) {
            evidence.push(format!("env_key:{key_only}"));
            return Some(RunnerProviderDetection {
                provider: provider.to_string(),
                confidence: "high".to_string(),
                evidence,
            });
        }
    }

    // 4. `runner_name` patterns.
    if let Some(raw_name) = input.runner_name.map(str::trim).filter(|s| !s.is_empty()) {
        let low = raw_name.to_ascii_lowercase();
        if low.starts_with("github actions") {
            evidence.push(format!("runner_name:{raw_name}"));
            return Some(RunnerProviderDetection {
                provider: "github-hosted".to_string(),
                confidence: "high".to_string(),
                evidence,
            });
        }
        if let Some(provider) = match_third_party_token(&low) {
            evidence.push(format!("runner_name:{raw_name}"));
            let confidence = if low.starts_with("blacksmith")
                || low.starts_with("nscloud")
                || low.starts_with("namespace")
                || low.starts_with("runs-on")
                || low.starts_with("warpbuild")
                || low.starts_with("ubicloud")
                || low.starts_with("depot")
                || low.starts_with("tenki")
                || low.starts_with("buildjet")
                || low.starts_with("cirrus")
            {
                "high"
            } else {
                "medium"
            };
            return Some(RunnerProviderDetection {
                provider: provider.to_string(),
                confidence: confidence.to_string(),
                evidence,
            });
        }
    }

    // 5. `RUNNER_ENVIRONMENT == "github-hosted"`.
    if let Some(env_val) = input
        .runner_environment
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let low = env_val.to_ascii_lowercase();
        if low == "github-hosted" {
            evidence.push("env:RUNNER_ENVIRONMENT=github-hosted".to_string());
            return Some(RunnerProviderDetection {
                provider: "github-hosted".to_string(),
                confidence: "high".to_string(),
                evidence,
            });
        }
        if low == "self-hosted" {
            has_self_hosted_label = true;
            evidence.push("env:RUNNER_ENVIRONMENT=self-hosted".to_string());
        }
    }

    // 6. Self-hosted + DMI/hypervisor cloud hint.
    if has_self_hosted_label {
        if let Some((cloud_provider, dmi_tag)) = infer_self_hosted_cloud(input.hardware) {
            evidence.push(dmi_tag);
            return Some(RunnerProviderDetection {
                provider: cloud_provider.to_string(),
                confidence: "medium".to_string(),
                evidence,
            });
        }
        return Some(RunnerProviderDetection {
            provider: "self-hosted".to_string(),
            confidence: "medium".to_string(),
            evidence,
        });
    }

    if let Some(raw_name) = input.runner_name.map(str::trim).filter(|s| !s.is_empty()) {
        evidence.push(format!("runner_name:{raw_name}"));
    }
    Some(RunnerProviderDetection {
        provider: "unknown".to_string(),
        confidence: "low".to_string(),
        evidence,
    })
}

fn normalize_provider_id(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "github" | "github-hosted" | "github_hosted" | "gha" => "github-hosted".to_string(),
        "blacksmith" => "blacksmith".to_string(),
        "namespace" | "nscloud" => "namespace".to_string(),
        "runs-on" | "runson" | "runs_on" => "runs-on".to_string(),
        "warpbuild" | "warp" => "warpbuild".to_string(),
        "buildjet" => "buildjet".to_string(),
        "ubicloud" => "ubicloud".to_string(),
        "depot" => "depot".to_string(),
        "tenki" => "tenki".to_string(),
        "cirrus" => "cirrus".to_string(),
        "codebuild" | "aws-codebuild" | "aws_codebuild" => "aws-codebuild".to_string(),
        "arc" | "k8s-arc" | "kubernetes-arc" | "actions-runner-controller" => "k8s-arc".to_string(),
        "actuated" => "actuated".to_string(),
        "sprinters" => "sprinters".to_string(),
        "hyperenv" => "hyperenv".to_string(),
        "stepsecurity" | "step-security" => "stepsecurity".to_string(),
        "garm" => "garm".to_string(),
        "fly" | "flyio" | "fly.io" => "fly".to_string(),
        "orka" | "macstadium" => "orka".to_string(),
        "tart" => "tart".to_string(),
        "aws-ecs" | "aws_ecs" | "ecs" | "fargate" => "aws-ecs".to_string(),
        "nomad" => "nomad".to_string(),
        "local-act" | "act" => "local-act".to_string(),
        "self-hosted-aws" | "self_hosted_aws" => "self-hosted-aws".to_string(),
        "self-hosted-gcp" | "self_hosted_gcp" => "self-hosted-gcp".to_string(),
        "self-hosted-azure" | "self_hosted_azure" => "self-hosted-azure".to_string(),
        "self-hosted-hetzner" | "self_hosted_hetzner" => "self-hosted-hetzner".to_string(),
        "self-hosted-oci" | "self_hosted_oci" => "self-hosted-oci".to_string(),
        "self-hosted-digitalocean" | "self_hosted_digitalocean" => {
            "self-hosted-digitalocean".to_string()
        }
        "self-hosted-ovh" | "self_hosted_ovh" => "self-hosted-ovh".to_string(),
        "self-hosted-vultr" | "self_hosted_vultr" => "self-hosted-vultr".to_string(),
        "self-hosted-scaleway" | "self_hosted_scaleway" => "self-hosted-scaleway".to_string(),
        "self-hosted-linode" | "self_hosted_linode" => "self-hosted-linode".to_string(),
        "self-hosted" | "self_hosted" => "self-hosted".to_string(),
        _ => low,
    }
}

fn match_third_party_token(low: &str) -> Option<&'static str> {
    if low.starts_with("blacksmith-") || low == "blacksmith" || low.contains("blacksmith") {
        Some("blacksmith")
    } else if low.starts_with("nscloud-")
        || low.starts_with("namespace-")
        || low == "nscloud"
        || low == "namespace"
        || low.contains("nscloud")
        || low.contains("namespace")
    {
        Some("namespace")
    } else if low.starts_with("runs-on=")
        || low.starts_with("runs-on-")
        || low.starts_with("runs-on")
    {
        Some("runs-on")
    } else if low.starts_with("warpbuild-")
        || low.starts_with("warp-")
        || low == "warpbuild"
        || low.contains("warpbuild")
    {
        Some("warpbuild")
    } else if low.starts_with("ubicloud-") || low == "ubicloud" || low.contains("ubicloud") {
        Some("ubicloud")
    } else if low.starts_with("depot-") || low == "depot" || low.contains("depot") {
        Some("depot")
    } else if low.starts_with("tenki-") || low == "tenki" || low.contains("tenki") {
        Some("tenki")
    } else if low.starts_with("buildjet-") || low == "buildjet" || low.contains("buildjet") {
        Some("buildjet")
    } else if low.starts_with("cirrus-") || low == "cirrus" || low.contains("cirrus") {
        Some("cirrus")
    } else if low.starts_with("codebuild-") || low == "codebuild" || low.contains("aws-codebuild") {
        Some("aws-codebuild")
    } else if low.starts_with("arc-")
        || low == "k8s-arc"
        || low.contains("actions-runner-controller")
    {
        Some("k8s-arc")
    } else if low.starts_with("actuated-") || low == "actuated" {
        Some("actuated")
    } else if low.starts_with("sprinters-") || low == "sprinters" {
        Some("sprinters")
    } else if low.starts_with("hyperenv-") || low == "hyperenv" {
        Some("hyperenv")
    } else if low.starts_with("stepsecurity-")
        || low.starts_with("step-security-")
        || low == "stepsecurity"
    {
        Some("stepsecurity")
    } else if low.starts_with("garm-") || low == "garm" {
        Some("garm")
    } else if low.starts_with("fly-") || low.starts_with("flyio-") || low == "fly" {
        Some("fly")
    } else if low.starts_with("orka-") || low.starts_with("macstadium-") || low == "orka" {
        Some("orka")
    } else if low.starts_with("tart-") || low == "tart" {
        Some("tart")
    } else {
        None
    }
}

fn is_standard_github_label(low: &str) -> bool {
    low.starts_with("ubuntu-")
        || low.starts_with("macos-")
        || low.starts_with("windows-")
        || low == "ubuntu-latest"
        || low == "macos-latest"
        || low == "windows-latest"
}

fn match_env_key_provider(key: &str) -> Option<&'static str> {
    let up = key.to_ascii_uppercase();
    if up.starts_with("BLACKSMITH") || up == "STICKYDISK_MOUNT" {
        Some("blacksmith")
    } else if up.starts_with("NSC_") || up == "NSC" {
        Some("namespace")
    } else if up.starts_with("RUNS_ON") {
        Some("runs-on")
    } else if up.starts_with("WARPBUILD") || up.starts_with("WARP_") {
        Some("warpbuild")
    } else if up.starts_with("UBICLOUD") {
        Some("ubicloud")
    } else if up.starts_with("DEPOT") {
        Some("depot")
    } else if up.starts_with("TENKI") {
        Some("tenki")
    } else if up.starts_with("BUILDJET") {
        Some("buildjet")
    } else if up.starts_with("CIRRUS") {
        Some("cirrus")
    } else if up.starts_with("CODEBUILD_") {
        Some("aws-codebuild")
    } else if up == "ACTIONS_RUNNER_POD_NAME" || up == "KUBERNETES_SERVICE_HOST" {
        Some("k8s-arc")
    } else if up.starts_with("SPRINTERS") {
        Some("sprinters")
    } else if up.starts_with("FLY_") {
        Some("fly")
    } else if up.starts_with("ORKA_") {
        Some("orka")
    } else if up.starts_with("TART_") {
        Some("tart")
    } else if up.starts_with("ECS_CONTAINER_METADATA") {
        Some("aws-ecs")
    } else if up.starts_with("NOMAD_") {
        Some("nomad")
    } else if up == "ACT" {
        Some("local-act")
    } else {
        None
    }
}

fn infer_self_hosted_cloud(hw: &HardwareFingerprint) -> Option<(&'static str, String)> {
    let vendor = hw.dmi_sys_vendor.as_deref().unwrap_or("");
    let product = hw.dmi_product_name.as_deref().unwrap_or("");
    let hv = hw.hypervisor.as_deref().unwrap_or("");
    let combined = format!("{vendor} {product} {hv}").to_ascii_lowercase();

    if combined.contains("amazon") || combined.contains("ec2") || combined.contains("aws nitro") {
        let tag = if vendor.is_empty() {
            "dmi:Amazon EC2".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-aws", tag))
    } else if combined.contains("google") {
        let tag = if vendor.is_empty() {
            "dmi:Google Compute Engine".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-gcp", tag))
    } else if combined.contains("microsoft") || combined.contains("hyper-v") {
        let tag = if vendor.is_empty() {
            "dmi:Microsoft Hyper-V".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-azure", tag))
    } else if combined.contains("hetzner") {
        let tag = if vendor.is_empty() {
            "dmi:Hetzner".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-hetzner", tag))
    } else if combined.contains("oraclecloud") || combined.contains("oracle corporation") {
        let tag = if vendor.is_empty() {
            "dmi:OracleCloud".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-oci", tag))
    } else if combined.contains("digitalocean") {
        let tag = if vendor.is_empty() {
            "dmi:DigitalOcean".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-digitalocean", tag))
    } else if combined.contains("ovh") {
        let tag = if vendor.is_empty() {
            "dmi:OVH".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-ovh", tag))
    } else if combined.contains("vultr") {
        let tag = if vendor.is_empty() {
            "dmi:Vultr".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-vultr", tag))
    } else if combined.contains("scaleway") {
        let tag = if vendor.is_empty() {
            "dmi:Scaleway".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-scaleway", tag))
    } else if combined.contains("linode") || combined.contains("akamai") {
        let tag = if vendor.is_empty() {
            "dmi:Linode".to_string()
        } else {
            format!("dmi:{vendor}")
        };
        Some(("self-hosted-linode", tag))
    } else {
        None
    }
}

/// Inputs used to resolve build-machine cloud provider, region, zone, and instance placement.
#[derive(Debug)]
pub struct PlacementResolveInput<'a> {
    pub annotations: &'a BTreeMap<String, String>,
    pub placement_hints: Option<&'a PlacementHintsInput>,
    pub local_placement: Option<&'a MachinePlacement>,
    pub provider_region_hints: &'a BTreeMap<String, String>,
    pub runner_labels: &'a [String],
    pub runner_provider: Option<&'a str>,
    pub hardware: &'a HardwareFingerprint,
}

/// Resolves machine placement using deterministic 6-tier precedence:
/// 1. Explicit `annotations`
/// 2. Link-local IMDS (`placement_hints.imds`)
/// 3. Local `cloud-init` / `/etc/resolv.conf` / firmware (`local_placement`)
/// 4. Allowlisted provider env values (`provider_region_hints`) & `runner_labels`
/// 5. DMI / kernel flavor / `runner_provider` cloud inference
/// 6. Passive CDN headers (`cdn_cf_colo`, `cdn_asn`, `cdn_country`)
#[must_use]
pub fn resolve_machine_placement(input: &PlacementResolveInput<'_>) -> Option<MachinePlacement> {
    let mut out = MachinePlacement::default();
    let mut has_any = false;

    let set_if_empty = |slot: &mut Option<String>, val: Option<&str>, tolower: bool| -> bool {
        if slot.is_some() {
            return false;
        }
        let Some(raw) = val.map(str::trim).filter(|s| is_safe_token(s)) else {
            return false;
        };
        *slot = Some(if tolower {
            raw.to_ascii_lowercase()
        } else {
            raw.to_string()
        });
        true
    };

    // Preserve legacy minimal fixtures with zero placement/runner metadata.
    let has_placement_ann = [
        "cloud_provider",
        "region",
        "zone",
        "availability_zone",
        "instance_type",
        "capacity_type",
    ]
    .iter()
    .any(|k| input.annotations.contains_key(*k));
    if !has_placement_ann
        && input.placement_hints.is_none()
        && input.local_placement.is_none()
        && input.provider_region_hints.is_empty()
        && input.runner_labels.is_empty()
        && input.runner_provider.is_none()
    {
        return None;
    }

    let set_zone_if_empty = |slot: &mut Option<String>, val: Option<&str>| -> bool {
        if slot.is_some() {
            return false;
        }
        let Some(raw) = val.map(str::trim).filter(|s| is_safe_zone_token(s)) else {
            return false;
        };
        *slot = Some(raw.to_ascii_lowercase());
        true
    };

    // 1. Explicit annotations (highest precedence).
    for (k, tolower) in [
        ("cloud_provider", true),
        ("region", true),
        ("zone", true),
        ("availability_zone", true),
        ("instance_type", false),
        ("capacity_type", true),
    ] {
        let Some(v) = input.annotations.get(k) else {
            continue;
        };
        let applied = match k {
            "cloud_provider" => set_if_empty(&mut out.cloud_provider, Some(v), tolower),
            "region" => set_if_empty(&mut out.region, Some(v), tolower),
            "zone" | "availability_zone" => set_zone_if_empty(&mut out.availability_zone, Some(v)),
            "instance_type" => set_if_empty(&mut out.instance_type, Some(v), tolower),
            "capacity_type" => set_if_empty(&mut out.capacity_type, Some(v), tolower),
            _ => false,
        };
        if applied {
            has_any = true;
            if k == "region" {
                out.region_source = Some("annotation".to_string());
                out.confidence = Some("high".to_string());
            }
            out.evidence.push(format!("annotation:{k}={}", v.trim()));
        }
    }

    // 2. Link-local IMDS (passed from Node pre.ts).
    if let Some(imds) = input.placement_hints.and_then(|h| h.imds.as_ref()) {
        if set_if_empty(
            &mut out.cloud_provider,
            imds.cloud_provider.as_deref(),
            true,
        ) {
            has_any = true;
        }
        if set_if_empty(&mut out.region, imds.region.as_deref(), true) {
            has_any = true;
            out.region_source = Some("imds".to_string());
            out.confidence = Some("high".to_string());
        }
        if set_zone_if_empty(
            &mut out.availability_zone,
            imds.availability_zone.as_deref(),
        ) {
            has_any = true;
        }
        if set_if_empty(
            &mut out.availability_zone_id,
            imds.availability_zone_id.as_deref(),
            true,
        ) {
            has_any = true;
        }
        if set_if_empty(&mut out.instance_type, imds.instance_type.as_deref(), false) {
            has_any = true;
        }
        if set_if_empty(&mut out.capacity_type, imds.capacity_type.as_deref(), true) {
            has_any = true;
        }
        for ev in &imds.evidence {
            push_unique(&mut out.evidence, ev);
        }
    }

    // 3. Local cloud-init / resolv.conf / DMI / NVMe model (captured by `xray init`).
    if let Some(lp) = input.local_placement {
        if set_if_empty(&mut out.cloud_provider, lp.cloud_provider.as_deref(), true) {
            has_any = true;
        }
        if set_if_empty(&mut out.region, lp.region.as_deref(), true) {
            has_any = true;
            out.region_source.clone_from(&lp.region_source);
            out.confidence
                .get_or_insert_with(|| lp.confidence.clone().unwrap_or_else(|| "high".to_string()));
        }
        if set_zone_if_empty(&mut out.availability_zone, lp.availability_zone.as_deref()) {
            has_any = true;
        }
        if set_if_empty(&mut out.instance_type, lp.instance_type.as_deref(), false) {
            has_any = true;
        }
        if set_if_empty(&mut out.capacity_type, lp.capacity_type.as_deref(), true) {
            has_any = true;
        }
        for ev in &lp.evidence {
            push_unique(&mut out.evidence, ev);
        }
    }

    // 4a. Allowlisted provider region/instance env values.
    for (key, raw_val) in input.provider_region_hints {
        let val = raw_val.trim();
        if val == "1" || !is_safe_token(val) {
            continue;
        }
        match key.as_str() {
            "RUNS_ON_AWS_REGION" | "SPRINTERS_REGION" => {
                if set_if_empty(&mut out.cloud_provider, Some("aws"), true) {
                    has_any = true;
                }
                if set_if_empty(&mut out.region, Some(val), true) {
                    has_any = true;
                    out.region_source = Some("provider_env".to_string());
                    out.confidence = Some("high".to_string());
                }
                push_unique(&mut out.evidence, &format!("env:{key}={val}"));
            }
            "RUNS_ON_INSTANCE_TYPE" => {
                if set_if_empty(&mut out.cloud_provider, Some("aws"), true) {
                    has_any = true;
                }
                if set_if_empty(&mut out.instance_type, Some(val), false) {
                    has_any = true;
                }
                push_unique(&mut out.evidence, &format!("env:{key}={val}"));
            }
            "BLACKSMITH_REGION" | "WARPBUILD_REGION" | "NSC_REGION" | "DEPOT_REGION"
            | "UBICLOUD_REGION" | "FLY_REGION" | "NOMAD_REGION" => {
                if set_if_empty(&mut out.region, Some(val), true) {
                    has_any = true;
                    out.region_source = Some("provider_env".to_string());
                    out.confidence = Some("high".to_string());
                }
                push_unique(&mut out.evidence, &format!("env:{key}={val}"));
            }
            "AWS_REGION" | "AWS_DEFAULT_REGION"
                if matches!(input.runner_provider, Some("aws-codebuild" | "aws-ecs")) =>
            {
                if set_if_empty(&mut out.cloud_provider, Some("aws"), true) {
                    has_any = true;
                }
                if set_if_empty(&mut out.region, Some(val), true) {
                    has_any = true;
                    out.region_source = Some("provider_env".to_string());
                    out.confidence = Some("high".to_string());
                }
                push_unique(&mut out.evidence, &format!("env:{key}={val}"));
            }
            _ => {}
        }
    }

    // 4b. Jobs API `runner_labels` region patterns (e.g. `runs-on=...,region=us-east-1`, `ubicloud-standard-4-eu-central-1`).
    for label in input.runner_labels {
        let low = label.trim().to_ascii_lowercase();
        if let Some(region) = extract_region_from_label(&low) {
            if set_if_empty(&mut out.region, Some(region), true) {
                has_any = true;
                out.region_source = Some("runner_label".to_string());
                out.confidence = Some("high".to_string());
                push_unique(&mut out.evidence, &format!("label_region:{region}"));
            }
        }
    }

    // 5. Fallback cloud inference from DMI / kernel flavor / runner_provider.
    if out.cloud_provider.is_none() {
        if let Some((cloud, tag)) =
            infer_cloud_from_hw_and_provider(input.hardware, input.runner_provider)
        {
            out.cloud_provider = Some(cloud.to_string());
            out.confidence.get_or_insert_with(|| "medium".to_string());
            push_unique(&mut out.evidence, &tag);
            has_any = true;
        }
    }

    // 6. Passive CDN headers (free CF-Ray colo + Transform-Rule ASN/country).
    if let Some(hints) = input.placement_hints {
        if set_if_empty(&mut out.cf_colo, hints.cdn_cf_colo.as_deref(), false) {
            if let Some(upper) = out.cf_colo.as_deref().map(str::to_ascii_uppercase) {
                push_unique(&mut out.evidence, &format!("cdn:colo={upper}"));
                out.cf_colo = Some(upper);
            }
            has_any = true;
        }
        if out.asn.is_none() {
            if let Some(asn) = hints.cdn_asn.filter(|&a| a > 0) {
                out.asn = Some(asn);
                push_unique(&mut out.evidence, &format!("cdn:asn={asn}"));
                has_any = true;
                if out.cloud_provider.is_none() {
                    if let Some(cloud) = infer_cloud_from_asn(asn) {
                        out.cloud_provider = Some(cloud.to_string());
                        out.confidence.get_or_insert_with(|| "medium".to_string());
                        push_unique(&mut out.evidence, &format!("asn:{asn}->{cloud}"));
                    }
                }
            }
        }
        if set_if_empty(&mut out.country, hints.cdn_country.as_deref(), false) {
            if let Some(upper) = out.country.as_deref().map(str::to_ascii_uppercase) {
                out.country = Some(upper);
            }
            has_any = true;
        }
    }

    has_any.then_some(out)
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !item.is_empty() && vec.len() < 24 && !vec.iter().any(|e| e == item) {
        vec.push(item.to_string());
    }
}

fn is_safe_token(raw: &str) -> bool {
    let len = raw.len();
    (2..=48).contains(&len)
        && raw.as_bytes()[0].is_ascii_alphanumeric()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_zone_token(raw: &str) -> bool {
    let len = raw.len();
    (1..=48).contains(&len)
        && raw.as_bytes()[0].is_ascii_alphanumeric()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn extract_region_from_label(low: &str) -> Option<&str> {
    const KNOWN_REGIONS: &[&str] = &[
        "us-east-1",
        "us-east-2",
        "us-west-1",
        "us-west-2",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
        "eu-central-1",
        "eu-central-2",
        "eu-north-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-northeast-1",
        "ap-south-1",
        "eastus2",
        "eastus",
        "westus2",
        "westus3",
        "centralus",
        "westeurope",
        "northeurope",
        "fsn1",
        "nbg1",
        "hel1",
        "ash",
        "hil",
        "sin",
    ];
    if let Some(idx) = low.find("region=") {
        let rest = &low[idx + "region=".len()..];
        let val = rest.split(['/', ',', ';', ' ']).next().unwrap_or(rest);
        if is_safe_token(val) {
            return Some(val);
        }
    }
    for &region in KNOWN_REGIONS {
        if low.ends_with(&format!("-{region}")) || low.ends_with(&format!("_{region}")) {
            return Some(region);
        }
    }
    None
}

fn infer_cloud_from_hw_and_provider(
    hw: &HardwareFingerprint,
    runner_provider: Option<&str>,
) -> Option<(&'static str, String)> {
    if let Some(ref flavor) = hw.kernel_cloud_flavor {
        let cloud = match flavor.as_str() {
            "azure" => Some("azure"),
            "aws" => Some("aws"),
            "gcp" => Some("gcp"),
            "oci" => Some("oci"),
            _ => None,
        };
        if let Some(c) = cloud {
            return Some((c, format!("kernel:{flavor}")));
        }
    }
    if let Some((self_id, tag)) = infer_self_hosted_cloud(hw) {
        let cloud = match self_id {
            "self-hosted-aws" => Some("aws"),
            "self-hosted-gcp" => Some("gcp"),
            "self-hosted-azure" => Some("azure"),
            "self-hosted-hetzner" => Some("hetzner"),
            "self-hosted-oci" => Some("oci"),
            "self-hosted-digitalocean" => Some("digitalocean"),
            "self-hosted-ovh" => Some("ovh"),
            "self-hosted-vultr" => Some("vultr"),
            "self-hosted-scaleway" => Some("scaleway"),
            "self-hosted-linode" => Some("linode"),
            _ => None,
        };
        if let Some(c) = cloud {
            return Some((c, tag));
        }
    }
    if runner_provider == Some("github-hosted") {
        if hw.os_family.eq_ignore_ascii_case("linux") {
            return Some(("azure", "provider:github-hosted-linux".to_string()));
        }
        if hw.os_family.eq_ignore_ascii_case("darwin") {
            return Some(("apple", "provider:github-hosted-macos".to_string()));
        }
    }
    if let Some(p @ ("runs-on" | "aws-codebuild" | "sprinters" | "hyperenv" | "aws-ecs")) =
        runner_provider
    {
        return Some(("aws", format!("provider:{p}")));
    }
    None
}

/// Maps well-known cloud ASNs to canonical cloud provider slugs.
#[must_use]
pub const fn infer_cloud_from_asn(asn: u32) -> Option<&'static str> {
    match asn {
        8075 => Some("azure"),
        16509 | 14618 => Some("aws"),
        15169 | 396_982 => Some("gcp"),
        24940 => Some("hetzner"),
        31898 => Some("oci"),
        16276 => Some("ovh"),
        14061 => Some("digitalocean"),
        20473 => Some("vultr"),
        _ => None,
    }
}
