//! Curated GHA runner SKU reference table matching `docs/specs/xray-v1.md` section 4.3.
//!
//! Purely informational metadata — never rewrites or normalizes measured step durations in v1.

/// Static reference entry for a known GitHub Actions runner CPU SKU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkuReference {
    pub sku_key: &'static str,
    pub class_label: &'static str,
    pub provenance: &'static str,
}

const SKU_TABLE: &[SkuReference] = &[
    SkuReference {
        sku_key: "xeon-6975p-c",
        class_label: "fast / NVMe class",
        provenance: "Observed in live ubuntu-24.04 benchmarks",
    },
    SkuReference {
        sku_key: "xeon-8573c",
        class_label: "fast (Emerald Rapids)",
        provenance: "Observed in live ubuntu-24.04 benchmarks",
    },
    SkuReference {
        sku_key: "epyc-9v74",
        class_label: "fast (Genoa)",
        provenance: "Observed in live ubuntu-24.04 benchmarks",
    },
    SkuReference {
        sku_key: "epyc-7763",
        class_label: "baseline (Milan)",
        provenance: "Observed in live ubuntu-24.04 benchmarks",
    },
    SkuReference {
        sku_key: "xeon-8370c",
        class_label: "baseline (Ice Lake)",
        provenance: "Catalog reference entry",
    },
    SkuReference {
        sku_key: "cobalt-100",
        class_label: "ARM64 (ubuntu-24.04-arm)",
        provenance: "Catalog reference entry",
    },
];

/// Looks up static qualitative metadata for a `cpu_sku_key`.
#[must_use]
pub fn lookup_sku_info(sku_key: Option<&str>) -> Option<SkuReference> {
    let key = sku_key?;
    SKU_TABLE.iter().copied().find(|entry| entry.sku_key == key)
}
