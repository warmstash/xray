//! Deterministic multi-provider GitHub Actions runner detection.
//!
//! Classifies execution across GitHub-hosted, third-party managed fleets (Blacksmith, Namespace,
//! RunsOn, WarpBuild, BuildJet, Ubicloud, Depot, Tenki, Cirrus), and cloud self-hosted fleets
//! strictly from safe metadata signals (annotations, Jobs API labels, allowlisted env-key presence,
//! runner name, `RUNNER_ENVIRONMENT`, and DMI/hypervisor hints).

use std::collections::BTreeMap;

use xray_protocol::HardwareFingerprint;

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
        "self-hosted-aws" | "self_hosted_aws" => "self-hosted-aws".to_string(),
        "self-hosted-gcp" | "self_hosted_gcp" => "self-hosted-gcp".to_string(),
        "self-hosted-azure" | "self_hosted_azure" => "self-hosted-azure".to_string(),
        "self-hosted-hetzner" | "self_hosted_hetzner" => "self-hosted-hetzner".to_string(),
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
    } else {
        None
    }
}
