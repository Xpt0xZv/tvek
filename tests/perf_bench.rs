use std::env;
use std::hint::black_box;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use tvek::lexer::DEFAULT_MAX_OUTPUT_BYTES;
use tvek::{format_json_into_buf, lint_json, lint_json_strict, FormatOptions};

const CORPUS_SEED: u64 = 0x5456_454B_3031_3034; // "TVEK0104"
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Clone, Copy)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() % (bound as u64)) as usize
    }

    #[inline]
    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkloadId {
    ApiUsersPretty,
    ApiUsersMinified,
    StringLogs,
    GeoJsonNumeric,
    JsoncConfig,
    FixableDirty,
}

impl WorkloadId {
    fn name(self) -> &'static str {
        match self {
            WorkloadId::ApiUsersPretty => "api_users_pretty",
            WorkloadId::ApiUsersMinified => "api_users_minified",
            WorkloadId::StringLogs => "string_logs",
            WorkloadId::GeoJsonNumeric => "geojson_numeric",
            WorkloadId::JsoncConfig => "jsonc_config",
            WorkloadId::FixableDirty => "fixable_dirty",
        }
    }

    fn hot_paths(self) -> &'static str {
        match self {
            WorkloadId::ApiUsersPretty => {
                "Short unescaped/escaped keys (`KeySet`), 2-space indent trivia, inline `roles` arrays"
            }
            WorkloadId::ApiUsersMinified => {
                "Zero-whitespace token transitions, prettifying expansion, `IndentTable` emission"
            }
            WorkloadId::StringLogs => {
                "Long ASCII/UTF-8/escaped log strings & URLs (AVX2/NEON/SWAR string scanner)"
            }
            WorkloadId::GeoJsonNumeric => {
                "Floats, negatives, exponents (`scan_number`), nested coordinates & scalar array overflow"
            }
            WorkloadId::JsoncConfig => {
                "`//` & `/* */` comments, unsorted object keys, `>80`-col string arrays"
            }
            WorkloadId::FixableDirty => {
                "UTF-8 BOM at offset 0, trailing object/array commas, JSONC comment preservation (`--fix`)"
            }
        }
    }
}

struct CorpusWorkload {
    id: WorkloadId,
    bytes: Vec<u8>,
    checksum: u64,
}

fn push_u64_dec(buf: &mut String, mut val: u64) {
    if val == 0 {
        buf.push('0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = 20;
    while val > 0 {
        i -= 1;
        tmp[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    for &b in &tmp[i..] {
        buf.push(b as char);
    }
}

fn push_i64_dec(buf: &mut String, val: i64) {
    if val < 0 {
        buf.push('-');
        push_u64_dec(buf, val.unsigned_abs());
    } else {
        push_u64_dec(buf, val as u64);
    }
}

fn build_api_users(scale: usize, pretty: bool) -> Vec<u8> {
    let mut rng = SplitMix64::new(CORPUS_SEED ^ 0x01);
    let count = 35 * scale.max(1);
    let mut out = String::with_capacity(count * if pretty { 540 } else { 380 });

    let first_names = [
        "Alice",
        "Bob",
        "Chloé",
        "Diego",
        "Elena",
        "François",
        "Gina",
        "Hiroshi",
        "İsmail",
        "Julia",
        "Kofi",
        "Łukasz",
    ];
    let departments = [
        "platform",
        "security",
        "infra",
        "storage",
        "analytics",
        "runtime",
        "networking",
        "compiler",
    ];
    let role_sets: [&[&str]; 4] = [
        &["reader"],
        &["reader", "writer"],
        &["admin", "auditor", "operator"],
        &["service", "metrics", "reader"],
    ];

    if pretty {
        out.push_str("{\n  \"meta\": {\n    \"version\": 2,\n    \"region\": \"us-east-1\",\n    \"cursor\": null,\n    \"truncated\": false\n  },\n  \"users\": [\n");
    } else {
        out.push_str(
            "{\"meta\":{\"version\":2,\"region\":\"us-east-1\",\"cursor\":null,\"truncated\":false},\"users\":[",
        );
    }

    for idx in 0..count {
        if idx > 0 {
            if pretty {
                out.push_str(",\n");
            } else {
                out.push(',');
            }
        }
        let name = first_names[rng.next_usize(first_names.len())];
        let dept = departments[rng.next_usize(departments.len())];
        let roles = role_sets[rng.next_usize(role_sets.len())];
        let active = rng.next_bool();
        let verified = rng.next_bool();
        let quota = 100 + (rng.next_u64() % 9900);
        let latency_ms = (rng.next_u64() % 5000) as f64 / 100.0;
        let has_escape_key = (idx % 16) == 0;

        if pretty {
            out.push_str("    {\n");
            out.push_str("      \"id\": ");
            push_u64_dec(&mut out, 100_000 + idx as u64);
            out.push_str(",\n      \"username\": \"user_");
            push_u64_dec(&mut out, idx as u64);
            out.push_str("\",\n      \"display_name\": \"");
            out.push_str(name);
            out.push_str("\",\n      \"department\": \"");
            out.push_str(dept);
            out.push_str("\",\n      \"active\": ");
            out.push_str(if active { "true" } else { "false" });
            out.push_str(",\n      \"verified\": ");
            out.push_str(if verified { "true" } else { "false" });
            out.push_str(",\n      \"deleted_at\": null");
            out.push_str(",\n      \"quota_mib\": ");
            push_u64_dec(&mut out, quota);
            out.push_str(&format!(",\n      \"p99_ms\": {:.2}", latency_ms));
            out.push_str(",\n      \"note\": \"team\\t");
            out.push_str(dept);
            out.push_str(" \\\"tier-1\\\"\",\n      \"roles\": [");
            for (r_i, role) in roles.iter().enumerate() {
                if r_i > 0 {
                    out.push_str(", ");
                }
                out.push('"');
                out.push_str(role);
                out.push('"');
            }
            if has_escape_key {
                out.push_str("],\n      \"caf\\u00e9_badge\": \"lvl-1\"");
            } else {
                out.push_str("],\n      \"region_code\": \"iad\"");
            }
            out.push_str(",\n      \"prefs\": {\n        \"theme\": \"dark\",\n        \"compact\": true,\n        \"retries\": 3\n      }\n    }");
        } else {
            out.push_str("{\"id\":");
            push_u64_dec(&mut out, 100_000 + idx as u64);
            out.push_str(",\"username\":\"user_");
            push_u64_dec(&mut out, idx as u64);
            out.push_str("\",\"display_name\":\"");
            out.push_str(name);
            out.push_str("\",\"department\":\"");
            out.push_str(dept);
            out.push_str("\",\"active\":");
            out.push_str(if active { "true" } else { "false" });
            out.push_str(",\"verified\":");
            out.push_str(if verified { "true" } else { "false" });
            out.push_str(",\"deleted_at\":null,\"quota_mib\":");
            push_u64_dec(&mut out, quota);
            out.push_str(&format!(",\"p99_ms\":{:.2}", latency_ms));
            out.push_str(",\"note\":\"team\\t");
            out.push_str(dept);
            out.push_str(" \\\"tier-1\\\"\",\"roles\":[");
            for (r_i, role) in roles.iter().enumerate() {
                if r_i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(role);
                out.push('"');
            }
            if has_escape_key {
                out.push_str("],\"caf\\u00e9_badge\":\"lvl-1\"");
            } else {
                out.push_str("],\"region_code\":\"iad\"");
            }
            out.push_str(",\"prefs\":{\"theme\":\"dark\",\"compact\":true,\"retries\":3}}");
        }
    }

    if pretty {
        out.push_str("\n  ]\n}\n");
    } else {
        out.push_str("]}");
    }
    out.into_bytes()
}

fn build_string_logs(scale: usize) -> Vec<u8> {
    let mut rng = SplitMix64::new(CORPUS_SEED ^ 0x02);
    let count = 34 * scale.max(1);
    let mut out = String::with_capacity(count * 520);
    let services = [
        "edge-proxy-envoy-ingress",
        "auth-token-verifier-svc",
        "ledger-wal-compactor",
        "blob-replication-worker",
    ];
    let paths = [
        "/api/v2/organizations/org_99481/projects/prj_2048/deployments?limit=50&include_meta=true",
        "/internal/v1/storage/shards/shard-0042/segments/seg-8839201/verify-checksum",
        "/graphql/persisted/q_8f92a1c4b7e0d3f6a5b4c3d2e1f09876?trace=1&region=eu-central-1",
        "/v3/telemetry/ingest/batch/stream-prod-us-west-2-collector-node-17",
    ];

    out.push_str("{\n  \"stream\": \"prod-structured-events\",\n  \"records\": [\n");
    for idx in 0..count {
        if idx > 0 {
            out.push_str(",\n");
        }
        let svc = services[rng.next_usize(services.len())];
        let path = paths[rng.next_usize(paths.len())];
        let status = match rng.next_usize(4) {
            0 => 200,
            1 => 201,
            2 => 204,
            _ => 429,
        };
        let dur_us = 150 + (rng.next_u64() % 45_000);

        out.push_str("    {\n      \"ts\": \"2026-11-29T06:45:");
        push_u64_dec(&mut out, (idx % 60) as u64);
        out.push_str(".418293Z\",\n      \"service\": \"");
        out.push_str(svc);
        out.push_str("\",\n      \"trace_id\": \"4bf92f3577b34da6a3ce929d0e0e4736-");
        push_u64_dec(&mut out, 10_000 + idx as u64);
        out.push_str("\",\n      \"url\": \"https://gateway.example.internal");
        out.push_str(path);
        out.push_str("\",\n      \"status\": ");
        push_u64_dec(&mut out, status);
        out.push_str(",\n      \"duration_us\": ");
        push_u64_dec(&mut out, dur_us);
        if (idx % 5) == 0 {
            out.push_str(",\n      \"message\": \"Completed request pipeline ✓ (stage=\\\"validate\\\", note=\\\"line1\\nline2\\\") with deterministic throughput checks across upstream replicas in 120 µs\"\n    }");
        } else {
            out.push_str(",\n      \"message\": \"Processed upstream HTTP/2 frame payload across stateless worker pool without backpressure stalls or retry amplification on primary route\"\n    }");
        }
    }
    out.push_str("\n  ]\n}\n");
    out.into_bytes()
}

fn build_geojson_numeric(scale: usize) -> Vec<u8> {
    let mut rng = SplitMix64::new(CORPUS_SEED ^ 0x03);
    let count = 24 * scale.max(1);
    let mut out = String::with_capacity(count * 780);

    out.push_str("{\n  \"type\": \"FeatureCollection\",\n  \"crs\": {\"type\": \"name\", \"properties\": {\"name\": \"urn:ogc:def:crs:OGC:1.3:CRS84\"}},\n  \"features\": [\n");
    for idx in 0..count {
        if idx > 0 {
            out.push_str(",\n");
        }
        let base_lon = -122.50 + ((rng.next_u64() % 10_000) as f64) * 0.0001;
        let base_lat = 37.70 + ((rng.next_u64() % 10_000) as f64) * 0.0001;
        let elev = (rng.next_u64() % 3000) as i64 - 50;
        let flux_exp = ((rng.next_u64() % 900) + 100) as f64;

        out.push_str("    {\n      \"type\": \"Feature\",\n      \"id\": ");
        push_u64_dec(&mut out, idx as u64);
        out.push_str(",\n      \"bbox\": [");
        out.push_str(&format!(
            "{:.5}, {:.5}, {:.5}, {:.5}",
            base_lon,
            base_lat,
            base_lon + 0.0125,
            base_lat + 0.0125
        ));
        out.push_str("],\n      \"properties\": {\n        \"elevation_m\": ");
        push_i64_dec(&mut out, elev);
        out.push_str(&format!(
            ",\n        \"irradiance\": {:.3}e-4,\n        \"delta\": -{:.4}E+2,\n        \"samples\": [",
            flux_exp,
            flux_exp * 0.01
        ));
        // 12 scalar numbers (~96 chars) exceeding 80-col inline budget after ~7 items
        for s_idx in 0..12 {
            if s_idx > 0 {
                out.push_str(", ");
            }
            let sample = ((rng.next_u64() % 10_000) as f64) * 0.01 - 25.0;
            out.push_str(&format!("{:.2}", sample));
        }
        out.push_str("]\n      },\n      \"geometry\": {\n        \"type\": \"LineString\",\n        \"coordinates\": [\n");
        for pt in 0..6 {
            if pt > 0 {
                out.push_str(",\n");
            }
            let d = (pt as f64) * 0.0015;
            out.push_str(&format!(
                "          [{:.6}, {:.6}]",
                base_lon + d,
                base_lat + d * 0.8
            ));
        }
        out.push_str("\n        ]\n      }\n    }");
    }
    out.push_str("\n  ]\n}\n");
    out.into_bytes()
}

fn build_jsonc_config(scale: usize) -> Vec<u8> {
    let mut rng = SplitMix64::new(CORPUS_SEED ^ 0x04);
    let count = 20 * scale.max(1);
    let mut out = String::with_capacity(count * 720);

    out.push_str("/*\n * Workspace service mesh configuration (JSONC)\n * Generated deterministically for benchmark verification.\n */\n{\n  // Global schema revision\n  \"zzz_schema\": 4,\n  \"aaa_environment\": \"staging\",\n  \"modules\": [\n");

    for idx in 0..count {
        if idx > 0 {
            out.push_str(",\n");
        }
        let port = 8000 + (rng.next_u64() % 1000);
        let workers = 2 + (rng.next_u64() % 16);
        let timeout_ms = 500 + (rng.next_u64() % 4500);

        out.push_str("    {\n      // Unsorted module keys with inline and block comments\n");
        out.push_str("      \"zeta_timeout_ms\": ");
        push_u64_dec(&mut out, timeout_ms);
        out.push_str(", // upstream deadline\n      \"mu_workers\": ");
        push_u64_dec(&mut out, workers);
        out.push_str(",\n      \"beta_service\": \"svc-node-");
        push_u64_dec(&mut out, idx as u64);
        out.push_str("\",\n\n      /* Port & routing policy */\n      \"alpha_port\": ");
        push_u64_dec(&mut out, port);
        out.push_str(",\n      \"omega_flags\": [\"tls13\", \"http2\", \"strict-sni\"],\n");
        out.push_str("      \"delta_origins\": [\"https://alpha.internal.example\", \"https://beta.internal.example\", \"https://gamma.internal.example\"],\n");
        out.push_str("      \"sorted_limits\": {\n        \"burst\": 128,\n        \"max_conns\": 4096,\n        \"rate_per_sec\": 1024\n      }\n    }");
    }

    out.push_str("\n  ] // end modules\n}\n");
    out.into_bytes()
}

fn build_fixable_dirty(scale: usize) -> Vec<u8> {
    let mut rng = SplitMix64::new(CORPUS_SEED ^ 0x05);
    let count = 63 * scale.max(1);
    let mut out = Vec::with_capacity(count * 450 + 16);

    // Prepend UTF-8 BOM (0xEF 0xBB 0xBF) repaired by `--fix`
    out.extend_from_slice(b"\xEF\xBB\xBF");

    let mut text = String::with_capacity(count * 450);
    text.push_str("// Auto-fixable dirty configuration payload\n{\n  \"cluster\": \"dirty-bench\",\n  \"items\": [\n");
    for idx in 0..count {
        let weight = 1 + (rng.next_u64() % 100);
        let enabled = rng.next_bool();
        text.push_str("    {\n      \"index\": ");
        push_u64_dec(&mut text, idx as u64);
        text.push_str(",\n      \"name\": \"node-");
        push_u64_dec(&mut text, idx as u64);
        text.push_str("\", /* inline comment */\n      \"weight\": ");
        push_u64_dec(&mut text, weight);
        text.push_str(",\n      \"enabled\": ");
        text.push_str(if enabled { "true" } else { "false" });
        // Intentional trailing commas in inner array and object
        text.push_str(",\n      \"tags\": [\"primary\", \"ssd\", \"az-1\",],\n    },\n");
    }
    // Intentional trailing commas on outer array and root object
    text.push_str("  ],\n}\n");
    out.extend_from_slice(text.as_bytes());
    out
}

fn generate_corpus(scale: usize) -> Vec<CorpusWorkload> {
    let builders: [(WorkloadId, Vec<u8>); 6] = [
        (WorkloadId::ApiUsersPretty, build_api_users(scale, true)),
        (WorkloadId::ApiUsersMinified, build_api_users(scale, false)),
        (WorkloadId::StringLogs, build_string_logs(scale)),
        (WorkloadId::GeoJsonNumeric, build_geojson_numeric(scale)),
        (WorkloadId::JsoncConfig, build_jsonc_config(scale)),
        (WorkloadId::FixableDirty, build_fixable_dirty(scale)),
    ];
    builders
        .into_iter()
        .map(|(id, bytes)| {
            let checksum = fnv1a_64(&bytes);
            CorpusWorkload {
                id,
                bytes,
                checksum,
            }
        })
        .collect()
}

#[derive(Clone, Copy)]
enum BenchOp {
    LintStrict,
    LintJsonc,
    FormatDefault,
    FormatStructural,
    FormatMinify,
    FormatSortKeys,
    FormatJsonc,
    FormatFix,
}

impl BenchOp {
    fn label(self) -> &'static str {
        match self {
            BenchOp::LintStrict => "lint_strict",
            BenchOp::LintJsonc => "lint_jsonc",
            BenchOp::FormatDefault => "format_default (w=80)",
            BenchOp::FormatStructural => "format_structural (w=0)",
            BenchOp::FormatMinify => "format_minify",
            BenchOp::FormatSortKeys => "format_sort_keys",
            BenchOp::FormatJsonc => "format_jsonc (w=80)",
            BenchOp::FormatFix => "format_fix (--fix)",
        }
    }

    #[inline]
    fn execute(self, input: &[u8], out_buf: &mut Vec<u8>) {
        let input = black_box(input);
        match self {
            BenchOp::LintStrict => {
                lint_json_strict(input, DEFAULT_MAX_OUTPUT_BYTES).expect("lint_strict must pass");
            }
            BenchOp::LintJsonc => {
                lint_json(input).expect("lint_jsonc must pass");
            }
            BenchOp::FormatDefault | BenchOp::FormatJsonc => {
                let opts = FormatOptions::default();
                format_json_into_buf(input, &opts, DEFAULT_MAX_OUTPUT_BYTES, out_buf)
                    .expect("format_default must pass");
                black_box(out_buf.as_slice());
            }
            BenchOp::FormatStructural => {
                let opts = FormatOptions {
                    line_width: 0,
                    ..FormatOptions::default()
                };
                format_json_into_buf(input, &opts, DEFAULT_MAX_OUTPUT_BYTES, out_buf)
                    .expect("format_structural must pass");
                black_box(out_buf.as_slice());
            }
            BenchOp::FormatMinify => {
                let opts = FormatOptions {
                    minify: true,
                    ..FormatOptions::default()
                };
                format_json_into_buf(input, &opts, DEFAULT_MAX_OUTPUT_BYTES, out_buf)
                    .expect("format_minify must pass");
                black_box(out_buf.as_slice());
            }
            BenchOp::FormatSortKeys => {
                let opts = FormatOptions {
                    sort_keys: true,
                    ..FormatOptions::default()
                };
                format_json_into_buf(input, &opts, DEFAULT_MAX_OUTPUT_BYTES, out_buf)
                    .expect("format_sort_keys must pass");
                black_box(out_buf.as_slice());
            }
            BenchOp::FormatFix => {
                let opts = FormatOptions {
                    fix: true,
                    ..FormatOptions::default()
                };
                format_json_into_buf(input, &opts, DEFAULT_MAX_OUTPUT_BYTES, out_buf)
                    .expect("format_fix must pass");
                black_box(out_buf.as_slice());
            }
        }
    }
}

struct BenchCellSpec {
    workload: WorkloadId,
    op: BenchOp,
}

const BENCH_MATRIX: &[BenchCellSpec] = &[
    BenchCellSpec {
        workload: WorkloadId::ApiUsersPretty,
        op: BenchOp::LintStrict,
    },
    BenchCellSpec {
        workload: WorkloadId::ApiUsersMinified,
        op: BenchOp::LintStrict,
    },
    BenchCellSpec {
        workload: WorkloadId::StringLogs,
        op: BenchOp::LintStrict,
    },
    BenchCellSpec {
        workload: WorkloadId::GeoJsonNumeric,
        op: BenchOp::LintStrict,
    },
    BenchCellSpec {
        workload: WorkloadId::ApiUsersPretty,
        op: BenchOp::FormatDefault,
    },
    BenchCellSpec {
        workload: WorkloadId::ApiUsersMinified,
        op: BenchOp::FormatDefault,
    },
    BenchCellSpec {
        workload: WorkloadId::StringLogs,
        op: BenchOp::FormatDefault,
    },
    BenchCellSpec {
        workload: WorkloadId::GeoJsonNumeric,
        op: BenchOp::FormatDefault,
    },
    BenchCellSpec {
        workload: WorkloadId::ApiUsersMinified,
        op: BenchOp::FormatStructural,
    },
    BenchCellSpec {
        workload: WorkloadId::GeoJsonNumeric,
        op: BenchOp::FormatStructural,
    },
    BenchCellSpec {
        workload: WorkloadId::ApiUsersPretty,
        op: BenchOp::FormatMinify,
    },
    BenchCellSpec {
        workload: WorkloadId::GeoJsonNumeric,
        op: BenchOp::FormatMinify,
    },
    BenchCellSpec {
        workload: WorkloadId::ApiUsersPretty,
        op: BenchOp::FormatSortKeys,
    },
    BenchCellSpec {
        workload: WorkloadId::JsoncConfig,
        op: BenchOp::FormatSortKeys,
    },
    BenchCellSpec {
        workload: WorkloadId::JsoncConfig,
        op: BenchOp::LintJsonc,
    },
    BenchCellSpec {
        workload: WorkloadId::JsoncConfig,
        op: BenchOp::FormatJsonc,
    },
    BenchCellSpec {
        workload: WorkloadId::FixableDirty,
        op: BenchOp::FormatFix,
    },
];

struct BenchResult {
    workload_name: &'static str,
    op: BenchOp,
    input_bytes: usize,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p50_mib_s: f64,
}

fn measure_cell(
    workload: &CorpusWorkload,
    op: BenchOp,
    samples_count: usize,
    warmup_min: Duration,
    target_sample_time: Duration,
) -> BenchResult {
    let mut out_buf = Vec::with_capacity(workload.bytes.len() * 2);
    let input = workload.bytes.as_slice();

    // Warmup: >= 5 iterations and >= warmup_min elapsed
    let warmup_start = Instant::now();
    let mut warmup_iters = 0usize;
    while warmup_iters < 5 || warmup_start.elapsed() < warmup_min {
        op.execute(input, &mut out_buf);
        warmup_iters += 1;
    }
    let avg_warmup_ns = (warmup_start.elapsed().as_nanos() as f64 / warmup_iters as f64).max(1.0);
    let target_ns = target_sample_time.as_nanos() as f64;
    let inner_loops = if target_ns > 0.0 {
        ((target_ns / avg_warmup_ns).round() as usize).clamp(1, 10_000)
    } else {
        1
    };

    let mut per_iter_ms: Vec<f64> = Vec::with_capacity(samples_count);
    for _ in 0..samples_count {
        let t0 = Instant::now();
        for _ in 0..inner_loops {
            op.execute(input, &mut out_buf);
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0 / (inner_loops as f64);
        per_iter_ms.push(elapsed_ms);
    }

    per_iter_ms.sort_by(|a, b| a.total_cmp(b));
    let min_ms = per_iter_ms[0];
    let p50_ms = per_iter_ms[per_iter_ms.len() / 2];
    let p95_idx = ((per_iter_ms.len() * 95) / 100).min(per_iter_ms.len() - 1);
    let p95_ms = per_iter_ms[p95_idx];
    let mib = (input.len() as f64) / (1024.0 * 1024.0);
    let p50_mib_s = if p50_ms > 0.0 {
        mib / (p50_ms / 1000.0)
    } else {
        0.0
    };

    BenchResult {
        workload_name: workload.id.name(),
        op,
        input_bytes: workload.bytes.len(),
        min_ms,
        p50_ms,
        p95_ms,
        p50_mib_s,
    }
}

fn geomean_mib_s<'a, I>(iter: I) -> f64
where
    I: IntoIterator<Item = &'a BenchResult>,
{
    let mut sum_ln = 0.0f64;
    let mut count = 0usize;
    for r in iter {
        if r.p50_mib_s > 0.0 {
            sum_ln += r.p50_mib_s.ln();
            count += 1;
        }
    }
    if count == 0 {
        0.0
    } else {
        (sum_ln / (count as f64)).exp()
    }
}

fn detect_simd_backend() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            return "AVX2 (256-bit) + SWAR-64";
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        return "NEON (128-bit) + SWAR-64";
    }
    #[allow(unreachable_code)]
    "SWAR-64"
}

fn detect_rustc_version() -> String {
    let rustc_bin = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    if let Ok(out) = Command::new(rustc_bin).arg("--version").output() {
        if out.status.success() {
            if let Ok(s) = String::from_utf8(out.stdout) {
                return s.trim().to_string();
            }
        }
    }
    "rustc (unknown)".to_string()
}

#[test]
fn perf_bench_smoke_and_corpus_invariants() {
    let corpus_a = generate_corpus(1);
    let corpus_b = generate_corpus(1);
    assert_eq!(corpus_a.len(), 6);

    // 1. Deterministic FNV-1a64 verification
    for (a, b) in corpus_a.iter().zip(corpus_b.iter()) {
        assert_eq!(a.id.name(), b.id.name());
        assert_eq!(a.checksum, b.checksum);
        assert_eq!(a.bytes, b.bytes);
        assert!(!a.bytes.is_empty());
    }

    let find = |id: WorkloadId| -> &CorpusWorkload {
        corpus_a.iter().find(|w| w.id == id).expect("workload")
    };

    // 2. Strict RFC 8259 validity & formatting idempotency on strict JSON workloads
    let mut buf1 = Vec::new();
    let mut buf2 = Vec::new();
    for id in [
        WorkloadId::ApiUsersPretty,
        WorkloadId::ApiUsersMinified,
        WorkloadId::StringLogs,
        WorkloadId::GeoJsonNumeric,
    ] {
        let w = find(id);
        lint_json_strict(&w.bytes, DEFAULT_MAX_OUTPUT_BYTES).unwrap();

        format_json_into_buf(
            &w.bytes,
            &FormatOptions::default(),
            DEFAULT_MAX_OUTPUT_BYTES,
            &mut buf1,
        )
        .unwrap();
        format_json_into_buf(
            &buf1,
            &FormatOptions::default(),
            DEFAULT_MAX_OUTPUT_BYTES,
            &mut buf2,
        )
        .unwrap();
        assert_eq!(
            buf1,
            buf2,
            "Formatting must be idempotent for {}",
            id.name()
        );

        // Minify output must pass strict lint
        let min_opts = FormatOptions {
            minify: true,
            ..FormatOptions::default()
        };
        format_json_into_buf(&w.bytes, &min_opts, DEFAULT_MAX_OUTPUT_BYTES, &mut buf1).unwrap();
        lint_json_strict(&buf1, DEFAULT_MAX_OUTPUT_BYTES).unwrap();
    }

    // 3. JSONC & `--sort-keys` idempotency
    let jsonc = find(WorkloadId::JsoncConfig);
    assert!(lint_json_strict(&jsonc.bytes, DEFAULT_MAX_OUTPUT_BYTES).is_err());
    lint_json(&jsonc.bytes).unwrap();
    let sort_opts = FormatOptions {
        sort_keys: true,
        ..FormatOptions::default()
    };
    format_json_into_buf(
        &jsonc.bytes,
        &sort_opts,
        DEFAULT_MAX_OUTPUT_BYTES,
        &mut buf1,
    )
    .unwrap();
    format_json_into_buf(&buf1, &sort_opts, DEFAULT_MAX_OUTPUT_BYTES, &mut buf2).unwrap();
    assert_eq!(buf1, buf2, "--sort-keys must be idempotent on JSONC");

    // 4. `--fix` repairs dirty BOM + trailing commas into valid JSONC
    let dirty = find(WorkloadId::FixableDirty);
    assert!(lint_json(&dirty.bytes).is_err());
    let fix_opts = FormatOptions {
        fix: true,
        ..FormatOptions::default()
    };
    format_json_into_buf(&dirty.bytes, &fix_opts, DEFAULT_MAX_OUTPUT_BYTES, &mut buf1).unwrap();
    lint_json(&buf1).unwrap();

    // 5. Fast 2-sample timing harness smoke across all 17 benchmark cells
    for cell in BENCH_MATRIX {
        let w = find(cell.workload);
        let res = measure_cell(w, cell.op, 2, Duration::ZERO, Duration::ZERO);
        assert!(res.p50_mib_s > 0.0);
    }
}

#[test]
#[ignore]
fn run_full_perf_benchmark_suite() {
    let corpus = generate_corpus(100);
    let logical_cores = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let rustc_ver = detect_rustc_version();
    let simd_backend = detect_simd_backend();

    println!("\n=== tvek Zero-Dependency Performance Benchmark Suite ===");
    println!("- Version: `tvek v{}`", env!("CARGO_PKG_VERSION"));
    println!(
        "- Platform: `{}-{}` ({} logical cores)",
        env::consts::OS,
        env::consts::ARCH,
        logical_cores
    );
    println!("- SIMD Backend: `{}`", simd_backend);
    println!("- Compiler: `{}`", rustc_ver);
    println!("\n### Deterministic Corpus Manifest (`scale = 100`)\n");
    println!("| Workload | Size (Bytes) | Size (KiB) | FNV-1a64 Checksum | Hot Paths Covered |");
    println!("| :--- | ---: | ---: | :--- | :--- |");
    for w in &corpus {
        println!(
            "| `{}` | {} | {:.1} | `0x{:016x}` | {} |",
            w.id.name(),
            w.bytes.len(),
            (w.bytes.len() as f64) / 1024.0,
            w.checksum,
            w.id.hot_paths()
        );
    }

    let mut results = Vec::with_capacity(BENCH_MATRIX.len());
    for spec in BENCH_MATRIX {
        let workload = corpus
            .iter()
            .find(|w| w.id == spec.workload)
            .expect("workload present");
        let res = measure_cell(
            workload,
            spec.op,
            25,
            Duration::from_millis(30),
            Duration::from_millis(5),
        );
        results.push(res);
    }

    let overall_geomean = geomean_mib_s(&results);
    let lint_geomean = geomean_mib_s(
        results
            .iter()
            .filter(|r| matches!(r.op, BenchOp::LintStrict)),
    );
    let fmt_default_geomean = geomean_mib_s(
        results
            .iter()
            .filter(|r| matches!(r.op, BenchOp::FormatDefault)),
    );
    let fmt_minify_geomean = geomean_mib_s(
        results
            .iter()
            .filter(|r| matches!(r.op, BenchOp::FormatMinify)),
    );
    let fmt_sort_geomean = geomean_mib_s(
        results
            .iter()
            .filter(|r| matches!(r.op, BenchOp::FormatSortKeys)),
    );
    let fmt_jsonc = results
        .iter()
        .find(|r| matches!(r.op, BenchOp::FormatJsonc))
        .map(|r| r.p50_mib_s)
        .unwrap_or(0.0);
    let fmt_fix = results
        .iter()
        .find(|r| matches!(r.op, BenchOp::FormatFix))
        .map(|r| r.p50_mib_s)
        .unwrap_or(0.0);

    println!("\n### Headline Mode Throughput Summary (p50 MiB/s)\n");
    println!("| Version | Lint Strict (GeoMean) | Format w=80 (GeoMean) | Minify (GeoMean) | Sort Keys (GeoMean) | JSONC Format | Auto-Fix (`--fix`) | All-17 GeoMean MiB/s |");
    println!("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    println!(
        "| `v{}` | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | **{:.1}** |",
        env!("CARGO_PKG_VERSION"),
        lint_geomean,
        fmt_default_geomean,
        fmt_minify_geomean,
        fmt_sort_geomean,
        fmt_jsonc,
        fmt_fix,
        overall_geomean
    );

    println!(
        "\n### Full Benchmark Matrix (`25` samples/cell, `p50` sorted per-iteration latency)\n"
    );
    println!("| Workload | Operation | Input KiB | Min (ms) | p50 (ms) | p95 (ms) | p50 MiB/s |");
    println!("| :--- | :--- | ---: | ---: | ---: | ---: | ---: |");
    for r in &results {
        println!(
            "| `{}` | `{}` | {:.1} | {:.3} | {:.3} | {:.3} | {:.1} |",
            r.workload_name,
            r.op.label(),
            (r.input_bytes as f64) / 1024.0,
            r.min_ms,
            r.p50_ms,
            r.p95_ms,
            r.p50_mib_s
        );
    }
    println!(
        "\n**Overall Geometric Mean (`17` cells)**: **{:.2} MiB/s**\n",
        overall_geomean
    );
}
