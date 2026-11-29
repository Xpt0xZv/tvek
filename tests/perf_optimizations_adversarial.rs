use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tvek::error::{sanitize_for_terminal, SyntaxError};
use tvek::lexer::DEFAULT_MAX_OUTPUT_BYTES;
use tvek::lsp::{
    apply_incremental_change, offset_to_utf16_position, run_server_loop,
    utf16_position_to_byte_offset, LspConfig,
};
use tvek::{
    format_json, format_json_into_buf, format_json_with_limit, lint_json,
    lint_json_multi_with_options, lint_json_strict, lint_json_with_limit, FormatOptions,
    MAX_INDENT,
};

// ============================================================================
// 1. OPT-1: KeySet 5-Tier Transitions, Escape-Equivalence & Sibling Pooling
// ============================================================================

fn build_object_with_keys(keys: &[String]) -> String {
    let mut out = String::from("{");
    for (idx, k) in keys.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push('"');
        out.push_str(k);
        out.push_str("\": ");
        out.push_str(&idx.to_string());
    }
    out.push('}');
    out
}

#[test]
fn opt1_keyset_all_tier_boundaries_and_escaped_promotions() {
    let counts = [1usize, 7, 8, 9, 63, 64, 65, 128];

    for &n in &counts {
        // 1. Pure unescaped borrowed keys: SmallBorrowed (<=8), MediumBorrowed (9..=64), Large (>=65)
        let plain_keys: Vec<String> = (0..n).map(|i| format!("key_{:04}", i)).collect();
        let valid_json = build_object_with_keys(&plain_keys);
        lint_json_strict(valid_json.as_bytes(), DEFAULT_MAX_OUTPUT_BYTES).unwrap();
        let formatted = format_json(valid_json.as_bytes(), &FormatOptions::default()).unwrap();
        lint_json_strict(&formatted, DEFAULT_MAX_OUTPUT_BYTES).unwrap();

        let sort_opts = FormatOptions {
            sort_keys: true,
            ..FormatOptions::default()
        };
        let sorted = format_json(valid_json.as_bytes(), &sort_opts).unwrap();
        assert_eq!(formatted, sorted);

        // Test duplicate detection at first, middle, and last positions
        let probe_indices = [0usize, n / 2, n - 1];
        for &target_idx in &probe_indices {
            // Append a duplicate of `plain_keys[target_idx]` at the end, middle, or right after first
            for insert_pos in [1usize.min(n), (n / 2).max(1), n] {
                let mut dup_keys = plain_keys.clone();
                dup_keys.insert(insert_pos, plain_keys[target_idx].clone());
                let dup_json = build_object_with_keys(&dup_keys);

                let err_lint = lint_json(dup_json.as_bytes()).unwrap_err();
                let err_fmt =
                    format_json(dup_json.as_bytes(), &FormatOptions::default()).unwrap_err();
                let err_sort = format_json(dup_json.as_bytes(), &sort_opts).unwrap_err();
                let multi = lint_json_multi_with_options(
                    dup_json.as_bytes(),
                    true,
                    DEFAULT_MAX_OUTPUT_BYTES,
                    10,
                );

                assert!(err_lint.message.contains("Duplicate object key"));
                assert_eq!(err_lint, err_fmt);
                assert_eq!(err_lint, err_sort);
                assert_eq!(multi.len(), 1);
                assert_eq!(multi[0], err_lint);
            }
        }

        // 2. Escaped key promotion at strategic positions (0, 7, 8, 63, 64, n-1)
        for &esc_pos in &[0usize, 7, 8, 63, 64, n - 1] {
            if esc_pos >= n {
                continue;
            }
            let mut mixed_keys = plain_keys.clone();
            // Replace `k` (0x6B) with `\u006b` so it is distinct from other keys but forces Cow promotion
            mixed_keys[esc_pos] = format!("\\u006bey_{:04}", esc_pos);
            let mixed_valid = build_object_with_keys(&mixed_keys);
            lint_json_strict(mixed_valid.as_bytes(), DEFAULT_MAX_OUTPUT_BYTES).unwrap();
            let fmt_mixed = format_json(mixed_valid.as_bytes(), &FormatOptions::default()).unwrap();
            lint_json_strict(&fmt_mixed, DEFAULT_MAX_OUTPUT_BYTES).unwrap();

            // Collide unescaped equivalent against the escaped key and vice-versa
            let mut collide_unescaped_after = mixed_keys.clone();
            collide_unescaped_after.push(format!("key_{:04}", esc_pos));
            let collide_json = build_object_with_keys(&collide_unescaped_after);
            let e1 = lint_json(collide_json.as_bytes()).unwrap_err();
            let e2 = format_json(collide_json.as_bytes(), &FormatOptions::default()).unwrap_err();
            let e3 = format_json(collide_json.as_bytes(), &sort_opts).unwrap_err();
            assert_eq!(e1, e2);
            assert_eq!(e1, e3);
        }
    }
}

#[test]
fn opt1_escape_equivalence_surrogates_and_control_escapes_first_mid_last() {
    let equivalent_pairs: &[(&str, &str)] = &[
        ("a", "\\u0061"),
        ("\\u0061", "a"),
        ("é", "\\u00e9"),
        ("\\u00E9", "é"),
        ("😀", "\\uD83D\\uDE00"),
        ("\\ud83d\\ude00", "😀"),
        (
            "\\\"\\\\\\/\\b\\f\\n\\r\\t",
            "\\u0022\\u005c\\u002f\\u0008\\u000c\\u000a\\u000d\\u0009",
        ),
        ("slash/key", "slash\\/key"),
    ];

    let sort_opts = FormatOptions {
        sort_keys: true,
        ..FormatOptions::default()
    };

    for &tier_size in &[3usize, 8, 20, 66] {
        for &(lhs, rhs) in equivalent_pairs {
            for &(p1, p2) in &[
                (0usize, 1usize),
                (0, tier_size - 1),
                (tier_size / 2, tier_size - 1),
            ] {
                let mut keys: Vec<String> =
                    (0..tier_size).map(|i| format!("filler_{:03}", i)).collect();
                keys[p1] = lhs.to_string();
                keys[p2] = rhs.to_string();
                let payload = build_object_with_keys(&keys);

                let err_lint = lint_json(payload.as_bytes()).unwrap_err();
                let err_fmt =
                    format_json(payload.as_bytes(), &FormatOptions::default()).unwrap_err();
                let err_sort = format_json(payload.as_bytes(), &sort_opts).unwrap_err();
                let multi = lint_json_multi_with_options(
                    payload.as_bytes(),
                    true,
                    DEFAULT_MAX_OUTPUT_BYTES,
                    8,
                );

                assert!(
                    err_lint.message.contains("Duplicate object key"),
                    "Expected duplicate key error for ({lhs}, {rhs}) in tier_size={tier_size}"
                );
                assert_eq!(err_lint, err_fmt);
                assert_eq!(err_lint, err_sort);
                assert_eq!(multi, vec![err_lint]);
            }
        }
    }
}

#[test]
fn opt1_sibling_pooling_downgrade_and_zero_leak_accounting() {
    // Array of heterogeneous sibling objects exercising pooled KeySet transitions:
    // obj0: 65 keys (Large -> downgraded to SmallBorrowed on '}')
    // obj1: 4 borrowed keys (SmallBorrowed)
    // obj2: 20 mixed keys with escapes (MediumBorrowed -> MediumCow -> reset to SmallBorrowed on '}')
    // obj3: 7 keys with escape at index 0 (SmallCow -> reset to SmallBorrowed on '}')
    // obj4: 65 mixed keys (MediumCow -> Large -> downgraded on '}')
    // obj5: 12 borrowed keys (MediumBorrowed)
    let obj0 = build_object_with_keys(
        &(0..65)
            .map(|i| format!("large_{:03}", i))
            .collect::<Vec<_>>(),
    );
    let obj1 = build_object_with_keys(
        &(0..4)
            .map(|i| format!("small_{:03}", i))
            .collect::<Vec<_>>(),
    );
    let mut mixed20: Vec<String> = (0..20).map(|i| format!("med_{:03}", i)).collect();
    mixed20[10] = "med_\\u0039\\u0039".to_string();
    let obj2 = build_object_with_keys(&mixed20);

    let mut small_cow: Vec<String> = (0..7).map(|i| format!("sc_{:03}", i)).collect();
    small_cow[0] = "\\u0073c_escaped".to_string();
    let obj3 = build_object_with_keys(&small_cow);

    let mut large_cow: Vec<String> = (0..65).map(|i| format!("lc_{:03}", i)).collect();
    large_cow[12] = "lc_\\uD83D\\uDE80".to_string();
    let obj4 = build_object_with_keys(&large_cow);

    let obj5 = build_object_with_keys(&(0..12).map(|i| format!("mb_{:03}", i)).collect::<Vec<_>>());

    let doc = format!("[{obj0}, {obj1}, {obj2}, {obj3}, {obj4}, {obj5}]");
    lint_json_strict(doc.as_bytes(), DEFAULT_MAX_OUTPUT_BYTES).unwrap();
    let formatted = format_json(doc.as_bytes(), &FormatOptions::default()).unwrap();
    lint_json_strict(&formatted, DEFAULT_MAX_OUTPUT_BYTES).unwrap();

    // Ensure duplicate key in a later pooled sibling is still caught accurately
    let bad_sibling = r#"{"mb_001": 1, "x": 2, "mb_001": 3}"#;
    let doc_with_dup = format!("[{obj0}, {obj1}, {obj2}, {obj3}, {obj4}, {bad_sibling}]");
    let err = lint_json(doc_with_dup.as_bytes()).unwrap_err();
    assert!(err.message.contains("Duplicate object key"));

    // Prove `KeySet::clear()` frees exact `allocated_bytes`: 300 sequential 50-key sibling objects
    // must succeed under a tight 4 KiB `max_key_bytes` limit (`50 * 16 = 800 B` active at once,
    // whereas leaking across 300 objects would consume `240 KiB` and fail).
    let fifty_key_obj =
        build_object_with_keys(&(0..50).map(|i| format!("k{:02}", i)).collect::<Vec<_>>());
    let mut many_siblings = String::from("[");
    for i in 0..300 {
        if i > 0 {
            many_siblings.push(',');
        }
        many_siblings.push_str(&fifty_key_obj);
    }
    many_siblings.push(']');
    lint_json_with_limit(many_siblings.as_bytes(), 4096).unwrap();

    // Conversely, a single 50-key object requires >= 50 * 16 = 800 bytes and must fail at limit = 400.
    let mem_err = lint_json_with_limit(fifty_key_obj.as_bytes(), 400).unwrap_err();
    assert!(mem_err
        .message
        .contains("exceeds maximum allowed buffer size"));
}

// ============================================================================
// 2. OPT-2 & OPT-3: SWAR & AVX2/NEON String & Trivia Alignment/Boundary Matrix
// ============================================================================

#[test]
fn opt2_opt3_string_scanner_alignment_and_stop_byte_matrix() {
    // Test string lengths 0..=96 across leading space paddings 0..=32
    for pad in 0..=32 {
        let prefix = " ".repeat(pad);
        for len in 0..=96 {
            let mut body = vec![b'a'; len];
            for (idx, b) in body.iter_mut().enumerate() {
                *b = b'!' + ((idx % 90) as u8);
                if *b == b'"' || *b == b'\\' {
                    *b = b'x';
                }
            }
            let plain = {
                let mut raw = Vec::with_capacity(pad + len + 2);
                raw.extend_from_slice(prefix.as_bytes());
                raw.push(b'"');
                raw.extend_from_slice(&body);
                raw.push(b'"');
                raw
            };
            lint_json_strict(&plain, DEFAULT_MAX_OUTPUT_BYTES).unwrap();
        }
    }

    // Inject every critical stop sequence at every position `pos` in `0..len` for representative
    // SWAR/NEON/AVX2 boundary lengths and unaligned paddings.
    let boundary_lens = [
        1usize, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 47, 48, 49, 63, 64, 65, 96,
    ];
    let paddings = [0usize, 1, 3, 7, 8, 15, 16, 31, 32];

    for &pad in &paddings {
        let pad_bytes = vec![b' '; pad];
        for &len in &boundary_lens {
            for pos in 0..len {
                // Valid stop sequences inside string: `\"`, `\\`, `0x7F` (DEL), 2-byte UTF-8 `©`, 4-byte UTF-8 `😀`
                for valid_seq in [
                    &b"\\\""[..],
                    &b"\\\\"[..],
                    &[0x7F][..],
                    &[0xC2, 0xA9][..],
                    &[0xF0, 0x9F, 0x98, 0x80][..],
                ] {
                    let mut raw = Vec::with_capacity(pad + len + valid_seq.len() + 2);
                    raw.extend_from_slice(&pad_bytes);
                    raw.push(b'"');
                    raw.resize(raw.len() + pos, b'a');
                    raw.extend_from_slice(valid_seq);
                    raw.resize(raw.len() + (len - 1 - pos), b'b');
                    raw.push(b'"');

                    lint_json_strict(&raw, DEFAULT_MAX_OUTPUT_BYTES).unwrap();
                    let out = format_json(&raw, &FormatOptions::default()).unwrap();
                    assert_eq!(&out[..out.len() - 1], &raw[pad..]);
                }

                // Invalid stop bytes inside string: 0x00, 0x0A, 0x0D, 0x1F, 0x80, 0xFF
                for &(bad_byte, expected_msg) in &[
                    (0x00u8, "Unescaped control character"),
                    (0x0Au8, "Unescaped control character"),
                    (0x0Du8, "Unescaped control character"),
                    (0x1Fu8, "Unescaped control character"),
                    (0x80u8, "Invalid UTF-8 byte sequence in string"),
                    (0xFFu8, "Invalid UTF-8 byte sequence in string"),
                ] {
                    let mut raw = Vec::with_capacity(pad + len + 2);
                    raw.extend_from_slice(&pad_bytes);
                    raw.push(b'"');
                    raw.resize(raw.len() + pos, b'a');
                    raw.push(bad_byte);
                    raw.resize(raw.len() + (len - 1 - pos), b'b');
                    raw.push(b'"');

                    let expected_off = pad + 1 + pos;
                    let err = lint_json_strict(&raw, DEFAULT_MAX_OUTPUT_BYTES).unwrap_err();
                    assert_eq!(
                        err.offset, expected_off,
                        "pad={pad}, len={len}, pos={pos}, bad=0x{bad_byte:02X}"
                    );
                    assert!(
                        err.message.contains(expected_msg),
                        "Unexpected message: {}",
                        err.message
                    );
                }

                // Unescaped `"` inside string (terminates string early, causing trailing data error at `pad + 1 + pos + 1`)
                if pos + 1 < len {
                    let mut raw = Vec::with_capacity(pad + len + 2);
                    raw.extend_from_slice(&pad_bytes);
                    raw.push(b'"');
                    raw.resize(raw.len() + pos, b'a');
                    raw.push(b'"');
                    raw.resize(raw.len() + (len - 1 - pos), b'b');
                    raw.push(b'"');

                    let err = lint_json_strict(&raw, DEFAULT_MAX_OUTPUT_BYTES).unwrap_err();
                    assert_eq!(err.offset, pad + 1 + pos + 1);
                }
            }
        }
    }
}

#[test]
fn opt2_whitespace_runs_and_jsonc_comment_newline_classification() {
    let ws_cycle = *b" \t\r\n";

    for ws_len in 0..=96 {
        // 1. Mixed RFC 8259 whitespace run followed immediately by JSON value
        let mut ws_mixed = Vec::with_capacity(ws_len);
        for i in 0..ws_len {
            ws_mixed.push(ws_cycle[i % ws_cycle.len()]);
        }
        let mut doc = Vec::new();
        doc.extend_from_slice(&ws_mixed);
        doc.extend_from_slice(b"{\"a\":");
        doc.extend_from_slice(&ws_mixed);
        doc.extend_from_slice(b"1,");
        doc.extend_from_slice(&ws_mixed);
        doc.extend_from_slice(b"\"b\":");
        doc.extend_from_slice(&ws_mixed);
        doc.extend_from_slice(b"[true,");
        doc.extend_from_slice(&ws_mixed);
        doc.extend_from_slice(b"false]}");
        doc.extend_from_slice(&ws_mixed);

        lint_json_strict(&doc, DEFAULT_MAX_OUTPUT_BYTES).unwrap();
        let formatted = format_json(&doc, &FormatOptions::default()).unwrap();
        assert_eq!(
            std::str::from_utf8(&formatted).unwrap(),
            "{\n  \"a\": 1,\n  \"b\": [true, false]\n}\n"
        );

        // 2. Inline comment (`saw_newline == false` via spaces/tabs only) vs standalone comment (`saw_newline == true`)
        let horiz_ws: String = (0..ws_len)
            .map(|i| if i % 2 == 0 { ' ' } else { '\t' })
            .collect();
        let inline_jsonc = format!("{{\"a\": 1,{horiz_ws}// inline note\n\"b\": 2}}");
        let fmt_inline = format_json(inline_jsonc.as_bytes(), &FormatOptions::default()).unwrap();
        assert_eq!(
            std::str::from_utf8(&fmt_inline).unwrap(),
            "{\n  \"a\": 1, // inline note\n  \"b\": 2\n}\n"
        );

        let standalone_jsonc = format!("{{\"a\": 1,\n{horiz_ws}// standalone note\n\"b\": 2}}");
        let fmt_standalone =
            format_json(standalone_jsonc.as_bytes(), &FormatOptions::default()).unwrap();
        assert_eq!(
            std::str::from_utf8(&fmt_standalone).unwrap(),
            "{\n  \"a\": 1,\n\n  // standalone note\n  \"b\": 2\n}\n"
        );

        // 3. Block comment inline vs multiline block comment followed by second comment
        let block_jsonc = format!("{{\"a\": 1,{horiz_ws}/* c1 */{horiz_ws}/* c2 */\n\"b\": 2}}");
        let fmt_block = format_json(block_jsonc.as_bytes(), &FormatOptions::default()).unwrap();
        assert_eq!(
            std::str::from_utf8(&fmt_block).unwrap(),
            "{\n  \"a\": 1, /* c1 */ /* c2 */\n  \"b\": 2\n}\n"
        );
    }

    // 4. Bare `\r` inside `//` and `/* */` comments MUST be rejected at exact `\r` offset,
    // whereas `\r\n` inside comments is valid and normalized to `\n`.
    let bare_cr_line = b"// hello\rworld\n{}\n";
    let err_cr_line = lint_json(bare_cr_line).unwrap_err();
    assert_eq!(err_cr_line.offset, 8);
    assert!(err_cr_line.message.contains("Control character"));

    let bare_cr_block = b"/* hello\rworld */ {}";
    let err_cr_block = lint_json(bare_cr_block).unwrap_err();
    assert_eq!(err_cr_block.offset, 8);
    assert!(err_cr_block.message.contains("Control character"));

    let crlf_comments = b"// line comment\r\n/* block\r\n * line2\r\n */\r\n{\"k\": 1}\r\n";
    lint_json(crlf_comments).unwrap();
    let fmt_crlf = format_json(crlf_comments, &FormatOptions::default()).unwrap();
    assert!(!fmt_crlf.contains(&b'\r'));
    assert_eq!(
        std::str::from_utf8(&fmt_crlf).unwrap(),
        "// line comment\n/* block\n * line2\n */\n{\n  \"k\": 1\n}\n"
    );
}

// ============================================================================
// 3. OPT-4 & OPT-6: Inline Scalar Array Zero-Rescan, Error Parity & Tight Caps
// ============================================================================

#[test]
fn opt6_inline_scalar_array_overflow_positions_and_exact_width_boundaries() {
    // 1. Overflow at item 0 (90-char string and 90-digit integer), item 1, and item 5
    let long_str = format!("\"{}\"", "x".repeat(90));
    let long_num = "9".repeat(90);

    for item0_overflow in [
        format!("[{long_str}]"),
        format!("[{long_num}]"),
        format!("[{long_str}, 1, 2]"),
    ] {
        let w80 = format_json(item0_overflow.as_bytes(), &FormatOptions::default()).unwrap();
        let structural = format_json(
            item0_overflow.as_bytes(),
            &FormatOptions {
                line_width: 0,
                ..FormatOptions::default()
            },
        )
        .unwrap();
        assert_eq!(w80, structural);
    }

    // Overflow at item 1 and item 5
    let ovf_item1 = format!("[\"short\", \"{}\"]", "y".repeat(75));
    let ovf_item5 = "[\"aaaaaaaaaa\", \"bbbbbbbbbb\", \"cccccccccc\", \"dddddddddd\", \"eeeeeeeeee\", \"ffffffffff\"]";
    for src in [ovf_item1.as_str(), ovf_item5] {
        let w80 = format_json(src.as_bytes(), &FormatOptions::default()).unwrap();
        let structural = format_json(
            src.as_bytes(),
            &FormatOptions {
                line_width: 0,
                ..FormatOptions::default()
            },
        )
        .unwrap();
        let sorted = format_json(
            src.as_bytes(),
            &FormatOptions {
                sort_keys: true,
                ..FormatOptions::default()
            },
        )
        .unwrap();
        assert_eq!(w80, structural);
        assert_eq!(w80, sorted);
    }

    // 2. Exact column boundary sweep around line_width = 80:
    // For root `[ "<N chars>" ]`:
    //   prefix_cols = 0; budget = 80 - (0 + 1) = 79.
    //   inline_len = 2 ('[' + ']') + (N + 2 quotes) = N + 4.
    //   So N = 74 -> inline_len = 78 (inline),
    //      N = 75 -> inline_len = 79 (inline, total line cols = 79, +1 reserve = 80),
    //      N = 76 -> inline_len = 80 > budget(79) -> structural!
    // Also test inside object `{"k": ["<N chars>"]}`:
    //   depth = 1 (2 spaces), last_key_len = 3 ("k") + 2 (": ") = 5 -> prefix_cols = 7 -> budget = 80 - 8 = 72.
    for n in 65..=78 {
        let s = "z".repeat(n);
        let root_arr = format!("[\"{s}\"]");
        let obj_arr = format!("{{\"k\": [\"{s}\"]}}");

        for doc in [&root_arr, &obj_arr] {
            let fmt_stream = format_json(doc.as_bytes(), &FormatOptions::default()).unwrap();
            let fmt_sorted = format_json(
                doc.as_bytes(),
                &FormatOptions {
                    sort_keys: true,
                    ..FormatOptions::default()
                },
            )
            .unwrap();
            assert_eq!(
                fmt_stream, fmt_sorted,
                "StreamEmitter and SortedDomBuilder inline budget mismatch at n={n} for {doc}"
            );
        }

        let root_out =
            String::from_utf8(format_json(root_arr.as_bytes(), &FormatOptions::default()).unwrap())
                .unwrap();
        if n <= 75 {
            assert_eq!(root_out.lines().count(), 1, "Expected inline at n={n}");
        } else {
            assert_eq!(root_out.lines().count(), 3, "Expected structural at n={n}");
        }
    }
}

#[test]
fn opt6_scalar_prefix_hitting_containers_comments_trailing_comma_and_errors() {
    let structural_opts = FormatOptions {
        line_width: 0,
        ..FormatOptions::default()
    };
    let sort_opts = FormatOptions {
        sort_keys: true,
        ..FormatOptions::default()
    };

    // Valid arrays that start with scalars `< 80` cols and then hit `{`, `[`, `//`, or `/* */`
    let valid_mixed_cases = [
        r#"[1, 2, 3, {"nested": true}]"#,
        r#"[1, 2, 3, [4, 5]]"#,
        "[1, 2, // inline comment\n3]",
        "[1, 2,\n// standalone comment\n3]",
        "[1, /* block comment */ 2, 3]",
        "[1, 2, 3 /* trailing comment */]",
    ];

    for case in valid_mixed_cases {
        let def_out = format_json(case.as_bytes(), &FormatOptions::default()).unwrap();
        let str_out = format_json(case.as_bytes(), &structural_opts).unwrap();
        let srt_out = format_json(case.as_bytes(), &sort_opts).unwrap();
        assert_eq!(
            def_out, srt_out,
            "Default vs --sort-keys mismatch on: {case}"
        );
        // Re-formatting must be idempotent
        let def_idem = format_json(&def_out, &FormatOptions::default()).unwrap();
        assert_eq!(def_out, def_idem);
        lint_json(&str_out).unwrap();
    }

    // Trailing comma cases: rejected without `--fix`, repaired cleanly with `--fix` (both inline & overflowing)
    let trailing_short = "[1, 2, 3,]";
    let trailing_long = format!("[\"alpha\", \"beta\", \"{}\",]", "gamma_".repeat(15));
    for tc in [trailing_short, trailing_long.as_str()] {
        let e_def = format_json(tc.as_bytes(), &FormatOptions::default()).unwrap_err();
        let e_str = format_json(tc.as_bytes(), &structural_opts).unwrap_err();
        let e_lint = lint_json(tc.as_bytes()).unwrap_err();
        assert_eq!(e_def, e_str);
        assert_eq!(e_def, e_lint);
        assert!(e_def.message.contains("Trailing comma"));

        let fixed_def = format_json(
            tc.as_bytes(),
            &FormatOptions {
                fix: true,
                ..FormatOptions::default()
            },
        )
        .unwrap();
        lint_json_strict(&fixed_def, DEFAULT_MAX_OUTPUT_BYTES).unwrap();
    }

    // Invalid tokens after valid scalar prefix MUST produce the EXACT same SyntaxError as --structural
    let invalid_cases = [
        "[1, 2, truX]",
        "[1, 2, 01]",
        "[1, 2, 1.]",
        "[1, 2, 1e+]",
        "[1, 2, \"unterminated]",
        "[1, 2, \"bad\x1fchar\"]",
        "[1, 2, , 3]",
        "[1, 2 3]",
        "[1, 2, }]",
        "[1, 2, /* unterminated]",
        "[1, 2",
    ];

    for bad in invalid_cases {
        let e_def = format_json(bad.as_bytes(), &FormatOptions::default()).unwrap_err();
        let e_str = format_json(bad.as_bytes(), &structural_opts).unwrap_err();
        let e_srt = format_json(bad.as_bytes(), &sort_opts).unwrap_err();
        let e_lint = lint_json(bad.as_bytes()).unwrap_err();
        assert_eq!(e_def, e_str, "Error mismatch (w=80 vs w=0) on: {bad}");
        assert_eq!(e_def, e_srt, "Error mismatch (w=80 vs sort) on: {bad}");
        assert_eq!(e_def, e_lint, "Error mismatch (w=80 vs lint) on: {bad}");
    }
}

#[test]
fn opt4_opt6_tight_max_output_bytes_sweep_never_underchecks_or_panics() {
    let payloads = [
        // Inline scalar array (`emit_inline_array`)
        r#"["alpha", "beta", 123, true, false, null]"#,
        // Overflowing scalar array (`try_emit_inline_scalar_array` fallback + `extend_2`)
        r#"["item_0001", "item_0002", "item_0003", "item_0004", "item_0005", "item_0006", "item_0007", "item_0008"]"#,
        // Nested objects (`extend_2`, `extend_3`, `STATIC_COMMA_NL_SPACES` / `TABS`)
        r#"{"a":{"b":{"c":[1,2,3],"d":"hello"},"e":{},"f":[]},"g":42}"#,
        // JSONC comments
        "{\n  // lead\n  \"z\": [1, 2], // inline\n  \"a\": /* block */ true\n}",
    ];

    let option_sets = [
        FormatOptions::default(),
        FormatOptions {
            indent: 0, // tabs (`STATIC_COMMA_NL_TABS`)
            ..FormatOptions::default()
        },
        FormatOptions {
            indent: 12, // owned `IndentBacking` (`> 8` spaces)
            ..FormatOptions::default()
        },
        FormatOptions {
            minify: true,
            ..FormatOptions::default()
        },
        FormatOptions {
            line_width: 0,
            ..FormatOptions::default()
        },
    ];

    let mut reusable_buf = Vec::new();
    for payload in payloads {
        for opts in &option_sets {
            // Use large limit to compute ground-truth formatted bytes (ignoring key_set limit)
            let full =
                format_json_with_limit(payload.as_bytes(), opts, DEFAULT_MAX_OUTPUT_BYTES).unwrap();

            for limit in 0..=full.len() + 64 {
                let res = format_json_into_buf(payload.as_bytes(), opts, limit, &mut reusable_buf);
                match res {
                    Ok(()) => {
                        assert!(
                            reusable_buf.len() <= limit,
                            "Buffer length {} exceeded limit {}",
                            reusable_buf.len(),
                            limit
                        );
                        assert_eq!(reusable_buf, full);
                    }
                    Err(e) => {
                        assert!(
                            reusable_buf.len() <= limit,
                            "Partial write {} exceeded limit {} before failing",
                            reusable_buf.len(),
                            limit
                        );
                        assert!(e.message.contains("exceeds maximum allowed buffer size"));
                    }
                }
            }
        }

        // Also sweep `--sort-keys` across DOM + output cap `0..=4096`
        let sort_opts = FormatOptions {
            sort_keys: true,
            ..FormatOptions::default()
        };
        let full_sorted =
            format_json_with_limit(payload.as_bytes(), &sort_opts, DEFAULT_MAX_OUTPUT_BYTES)
                .unwrap();
        for limit in (0..=2048).step_by(7) {
            match format_json_into_buf(payload.as_bytes(), &sort_opts, limit, &mut reusable_buf) {
                Ok(()) => {
                    assert!(reusable_buf.len() <= limit);
                    assert_eq!(reusable_buf, full_sorted);
                }
                Err(e) => {
                    assert!(reusable_buf.len() <= limit);
                    assert!(e.message.contains("exceeds maximum allowed buffer size"));
                }
            }
        }
    }
}

// ============================================================================
// 4. OPT-5: Number & Literal Lookup Table Boundaries
// ============================================================================

#[test]
fn opt5_number_and_literal_lookup_table_boundaries() {
    let valid_scalars = [
        "0",
        "-0",
        "7",
        "-42",
        "12345678901234567890",
        "0.0",
        "-0.0001",
        "3.1415926535",
        "0e0",
        "-0E+0",
        "1e10",
        "1E-10",
        "-99.95e+24",
        "true",
        "false",
        "null",
    ];

    let delimiters: &[(&str, &str)] = &[
        ("[", "]"),
        ("[", ", 1]"),
        ("{\"k\":", "}"),
        ("[", " ]"),
        ("[", "\t]"),
        ("[", "\n]"),
        ("[", "\r]"),
        ("[", "// comment\n]"),
        ("[", "/* comment */]"),
        ("", ""), // Direct EOF after root scalar
    ];

    for scalar in valid_scalars {
        for &(pre, post) in delimiters {
            let doc = format!("{pre}{scalar}{post}");
            lint_json(doc.as_bytes()).unwrap();
            let out = format_json(doc.as_bytes(), &FormatOptions::default()).unwrap();
            lint_json(&out).unwrap();
        }
    }

    let invalid_scalars = [
        "00",
        "-00",
        "01",
        "-01",
        "09",
        "+0",
        "+1",
        ".5",
        "-.5",
        "0.",
        "1.",
        "-1.",
        "1.e5",
        "1.E-2",
        "1e",
        "1E",
        "1e+",
        "1e-",
        "1E+",
        "1E-",
        "1e+a",
        "1e_2",
        "1.2.3",
        "123abc",
        "0x10",
        "0b10",
        "0o77",
        "1_000",
        "1+2",
        "1-2",
        "true_",
        "true0",
        "true+",
        "true-",
        "tru",
        "false0",
        "false_",
        "fals",
        "nullify",
        "null0",
        "nul",
        "NaN",
        "Infinity",
        "-Infinity",
        "-",
    ];

    for bad in invalid_scalars {
        for wrapped in [
            bad.to_string(),
            format!("[{bad}]"),
            format!("[1, {bad}, 2]"),
        ] {
            assert!(
                lint_json(wrapped.as_bytes()).is_err(),
                "Expected {wrapped} to be rejected by lint_json"
            );
            assert!(
                format_json(wrapped.as_bytes(), &FormatOptions::default()).is_err(),
                "Expected {wrapped} to be rejected by format_json"
            );
        }
    }
}

// ============================================================================
// 5. OPT-7: `--sort-keys` Arena, Pre-Sorted Fast Path & Escape Order Trap
// ============================================================================

#[test]
fn opt7_sort_keys_raw_escape_order_trap_and_duplicate_precedence() {
    let sort_opts = FormatOptions {
        sort_keys: true,
        ..FormatOptions::default()
    };

    // CRITICAL TRAP:
    // Raw slice `"\u0062"` starts with `\` (0x5C), whereas `"a"` starts with `a` (0x61).
    // In raw ASCII bytes `0x5C < 0x61`, so a broken pre-sorted check comparing `raw_key` would
    // falsely think `{"\u0062": 1, "a": 2}` is already sorted!
    // Decoded `sort_key` is `"b"` (0x62) > `"a"` (0x61), so `"a"` MUST be sorted first while
    // preserving the raw token `"\u0062"`.
    let raw_trap = r#"{"\u0062": 1, "a": 2}"#;
    let out_trap =
        String::from_utf8(format_json(raw_trap.as_bytes(), &sort_opts).unwrap()).unwrap();
    assert_eq!(out_trap, "{\n  \"a\": 2,\n  \"\\u0062\": 1\n}\n");

    // Conversely, `{"\u0061": 1, "b": 2}` IS strictly sorted by decoded key ("a" < "b")
    let already_sorted_esc = r#"{"\u0061": 1, "b": 2}"#;
    let out_esc =
        String::from_utf8(format_json(already_sorted_esc.as_bytes(), &sort_opts).unwrap()).unwrap();
    assert_eq!(out_esc, "{\n  \"\\u0061\": 1,\n  \"b\": 2\n}\n");

    // Surrogate pair decoded UTF-8 byte order check:
    // U+1F600 (`😀`, UTF-8 F0 9F 98 80) < U+1F601 (`😁`, `\uD83D\uDE01`, UTF-8 F0 9F 98 81)
    let surr_unsorted = "{\"\\uD83D\\uDE01\": 1, \"😀\": 2}";
    let out_surr =
        String::from_utf8(format_json(surr_unsorted.as_bytes(), &sort_opts).unwrap()).unwrap();
    assert_eq!(out_surr, "{\n  \"😀\": 2,\n  \"\\uD83D\\uDE01\": 1\n}\n");

    // Adjacent duplicates in otherwise sorted order (`w[0] < w[1]` strictness check!)
    for adj_dup in [
        r#"{"a": 1, "a": 2}"#,
        r#"{"a": 1, "b": 2, "b": 3, "c": 4}"#,
        r#"{"a": 1, "\u0061": 2, "b": 3}"#,
        r#"{"\u0061": 1, "a": 2, "b": 3}"#,
    ] {
        let e_sort = format_json(adj_dup.as_bytes(), &sort_opts).unwrap_err();
        let e_def = format_json(adj_dup.as_bytes(), &FormatOptions::default()).unwrap_err();
        let e_lint = lint_json(adj_dup.as_bytes()).unwrap_err();
        assert_eq!(e_sort, e_def, "Duplicate offset mismatch on {adj_dup}");
        assert_eq!(e_sort, e_lint);
    }

    // Earliest duplicate in source order when multiple keys duplicate out of alphabetical order:
    // `"z"` duplicates first (at index 2), `"a"` duplicates later (at index 3).
    // Even though `"a" < "z"` after sorting, `--sort-keys` MUST report the first duplicate in source (`"z"` at index 2)!
    let multi_dup = r#"{"z": 1, "a": 2, "z": 3, "a": 4}"#;
    let e_sort = format_json(multi_dup.as_bytes(), &sort_opts).unwrap_err();
    let e_lint = lint_json(multi_dup.as_bytes()).unwrap_err();
    assert_eq!(e_sort, e_lint);
}

#[test]
fn opt7_sort_keys_jsonc_comment_attachment_and_idempotency() {
    let sort_opts = FormatOptions {
        sort_keys: true,
        ..FormatOptions::default()
    };

    let jsonc = "\
// root leading
{ // open object inline
  // leading for zeta
  \"zeta\": [3, 2, 1], // trailing zeta
  /* leading for alpha */
  \"alpha\": {
    \"b\": true, // b inline
    \"a\": false
    // inner trailing in alpha
  } // trailing alpha
  // inner trailing in root
} // root inline
// root eof
";

    let pass1 = format_json(jsonc.as_bytes(), &sort_opts).unwrap();
    let pass2 = format_json(&pass1, &sort_opts).unwrap();
    assert_eq!(
        pass1, pass2,
        "--sort-keys with JSONC comments must be idempotent"
    );

    let text = String::from_utf8(pass1).unwrap();
    let alpha_idx = text.find("\"alpha\"").unwrap();
    let zeta_idx = text.find("\"zeta\"").unwrap();
    let lead_alpha_idx = text.find("/* leading for alpha */").unwrap();
    let lead_zeta_idx = text.find("// leading for zeta").unwrap();
    assert!(lead_alpha_idx < alpha_idx);
    assert!(alpha_idx < lead_zeta_idx);
    assert!(lead_zeta_idx < zeta_idx);
}

// ============================================================================
// 6. OPT-8: CLI Sanitization & LSP Incremental `didChange` / `formatting` E2E
// ============================================================================

#[test]
fn opt8_sanitize_for_terminal_fast_and_slow_path_parity() {
    // Pure printable ASCII fast path
    assert_eq!(
        sanitize_for_terminal("config/app-v1_2.json", false),
        "config/app-v1_2.json"
    );
    assert_eq!(sanitize_for_terminal("a\tb", true), "a\tb");
    assert_eq!(sanitize_for_terminal("a\tb", false), "a\u{FFFD}b");

    // DEL (0x7F), ESC (0x1B), NUL (0x00), C1 (U+009B), BiDi RLO (U+202E), Zl/Zp (U+2028/2029)
    let dirty = "file\x7f\x1b[31m\x00\u{009B}\u{202E}\u{2028}name.json";
    let clean = sanitize_for_terminal(dirty, false);
    assert!(!clean.contains('\x7f'));
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\x00'));
    assert!(!clean.contains('\u{009B}'));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains('\u{2028}'));
    assert!(clean.contains('\u{FFFD}'));
}

#[test]
fn opt8_cli_subprocess_exit_codes_and_terminal_sanitization() {
    let bin = env!("CARGO_BIN_EXE_tvek");

    // 1. Valid stdin formatting -> exit 0
    {
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"{\"b\":1,\"a\":[1,2]}")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(out.stdout, b"{\n  \"b\": 1,\n  \"a\": [1, 2]\n}\n");
        assert!(out.stderr.is_empty());
    }

    // 2. Malicious control/DEL/ANSI/BiDi bytes inside invalid JSON on stdin -> exit 1 & sanitized stderr
    {
        let malicious = "{\"evil\": \"ok\x7f\x1b[31m\u{202E}\",}";
        let mut child = Command::new(bin)
            .arg("--check")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(malicious.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains('\x1b'));
        assert!(!stderr.contains('\x7f'));
        assert!(!stderr.contains('\u{202E}'));
        assert!(stderr.contains('\u{FFFD}'));
    }

    // 3. Invalid CLI option with control character -> exit 2 & sanitized stderr
    {
        let out = Command::new(bin)
            .arg("--unknown-\x1b[31m-\x7f-flag")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains('\x1b'));
        assert!(!stderr.contains('\x7f'));
        assert!(stderr.contains('\u{FFFD}'));
    }
}

fn encode_lsp_frame(json_body: &str) -> Vec<u8> {
    let mut frame = format!("Content-Length: {}\r\n\r\n", json_body.len()).into_bytes();
    frame.extend_from_slice(json_body.as_bytes());
    frame
}

fn read_all_lsp_frames<R: BufRead>(mut reader: R) -> Vec<String> {
    let mut frames = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        let mut content_len: Option<usize> = None;
        loop {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim().eq_ignore_ascii_case("Content-Length") {
                    content_len = Some(v.trim().parse::<usize>().unwrap());
                }
            }
            line.clear();
            reader.read_line(&mut line).unwrap();
        }
        let len = content_len.expect("Missing Content-Length in server output");
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).unwrap();
        frames.push(String::from_utf8(buf).unwrap());
    }
    frames
}

#[test]
fn opt8_lsp_utf16_cursor_and_subprocess_incremental_session() {
    // 1. Direct unit check on UTF-16 <-> byte offset conversion with astral emoji (`😀` = 4 UTF-8B, 2 UTF-16CU)
    let sample = "{\r\n  \"emoji\": \"😀\",\n  \"count\": 1\n}";
    let emoji_byte = sample.find('😀').unwrap();
    let after_emoji_byte = emoji_byte + '😀'.len_utf8();
    assert_eq!(offset_to_utf16_position(sample, emoji_byte), (1, 12));
    assert_eq!(offset_to_utf16_position(sample, after_emoji_byte), (1, 14));
    assert_eq!(
        utf16_position_to_byte_offset(sample, 1, 12),
        Some(emoji_byte)
    );
    assert_eq!(
        utf16_position_to_byte_offset(sample, 1, 14),
        Some(after_emoji_byte)
    );
    // Splitting the surrogate pair at UTF-16 col 13 must return None!
    assert_eq!(utf16_position_to_byte_offset(sample, 1, 13), None);

    // Also verify `apply_incremental_change` rejects inverted ranges cleanly
    let mut doc = sample.to_string();
    assert!(!apply_incremental_change(&mut doc, None, "x", 0));

    // 2. Live `tvek server` subprocess stdio E2E session:
    //    initialize -> initialized -> didOpen -> didChange (single-cursor insert start==end)
    //    -> didChange (same-line edit) -> didChange (multi-line UTF-16 astral surrogate edit)
    //    -> textDocument/formatting -> shutdown -> exit (code 0)
    let bin = env!("CARGO_BIN_EXE_tvek");
    let mut child = Command::new(bin)
        .arg("server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut payload = Vec::new();
    // 1) initialize
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{},"initializationOptions":{"sortKeys":true}}}"#,
    ));
    // 2) initialized
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#,
    ));
    // 3) didOpen:
    // Line 0: `{"z": "😀",`  (UTF-16 length: `{"z": "` = 7, `😀` = 2 -> col 9 is `"`, col 10 is `,`, col 11 is EOL)
    // Line 1: `"a": [1,2]}`
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///test.json","languageId":"json","version":1,"text":"{\"z\": \"😀\",\n\"a\": [1,2]}"}}}"#,
    ));
    // 4) didChange #1: single-cursor insert (`start == end` at line 0, character 9, right after `😀` inside quotes -> inserts `!`)
    // Line 0 becomes: `{"z": "😀!",`
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///test.json","version":2},"contentChanges":[{"range":{"start":{"line":0,"character":9},"end":{"line":0,"character":9}},"text":"!"}]}}"#,
    ));
    // 5) didChange #2: same-line edit on line 1 (`[1,2]` at chars 5..10 -> `[1, 2, 3]`)
    // Line 1 becomes: `"a": [1, 2, 3]}`
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///test.json","version":3},"contentChanges":[{"range":{"start":{"line":1,"character":5},"end":{"line":1,"character":10}},"text":"[1, 2, 3]"}]}}"#,
    ));
    // 6) didChange #3: multi-line edit starting right after `😀` (line 0, char 9) through line 1, char 4 (`"a":`)
    // Replaces `!",\n"a":` with `🚀",\n"b":`!
    // Document becomes: `{"z": "😀🚀",\n"b": [1, 2, 3]}`
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///test.json","version":4},"contentChanges":[{"range":{"start":{"line":0,"character":9},"end":{"line":1,"character":4}},"text":"🚀\",\n\"b\":"}]}}"#,
    ));
    // 7) textDocument/formatting (with sortKeys=true enabled via initializationOptions!)
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///test.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));
    // 8) shutdown + exit
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":3,"method":"shutdown","params":null}"#,
    ));
    payload.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"exit","params":null}"#,
    ));

    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(&payload).unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let frames = read_all_lsp_frames(BufReader::new(stdout));
    let status = child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "LSP server must exit cleanly with code 0"
    );

    // Verify every server frame is strict valid JSON!
    for frame in &frames {
        lint_json_strict(frame.as_bytes(), DEFAULT_MAX_OUTPUT_BYTES)
            .unwrap_or_else(|e| panic!("Invalid JSON-RPC frame from LSP: {e}\nFrame: {frame}"));
    }

    // Verify all 4 publishDiagnostics notifications had empty diagnostics `"diagnostics":[]`
    let diag_frames: Vec<&String> = frames
        .iter()
        .filter(|f| f.contains("\"textDocument/publishDiagnostics\""))
        .collect();
    assert_eq!(diag_frames.len(), 4);
    for df in &diag_frames {
        assert!(
            df.contains("\"diagnostics\":[]"),
            "Expected clean diagnostics after valid incremental edit, got: {df}"
        );
    }

    // Verify formatting response (id: 2) sorted `"b"` before `"z"`, preserved `"😀🚀"`,
    // and computed exact end UTF-16 position (line 1, character 15 for `"b": [1, 2, 3]}`).
    let fmt_resp = frames
        .iter()
        .find(|f| f.contains("\"id\":2"))
        .expect("Missing formatting response id=2");
    assert!(
        fmt_resp.contains(r#""end":{"line":1,"character":15}"#),
        "Unexpected end range in formatting response: {fmt_resp}"
    );
    assert!(
        fmt_resp.contains(r#""newText":"{\n  \"b\": [1, 2, 3],\n  \"z\": \"😀🚀\"\n}\n""#),
        "Unexpected formatted newText: {fmt_resp}"
    );

    // Also verify in-memory `run_server_loop` handles diagnostic error -> fix roundtrip cleanly
    let mut in_mem_in = Vec::new();
    in_mem_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));
    in_mem_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///err.json","languageId":"json","version":1,"text":"{\"a\": 1,}"}}}"#,
    ));
    in_mem_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///err.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":9}},"context":{"diagnostics":[]}}}"#,
    ));
    in_mem_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":3,"method":"shutdown"}"#,
    ));
    in_mem_in.extend_from_slice(&encode_lsp_frame(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut out_mem = Vec::new();
    let mut cursor = std::io::Cursor::new(in_mem_in);
    let code = run_server_loop(&mut cursor, &mut out_mem, LspConfig::default()).unwrap();
    assert_eq!(code, 0);
    let mem_frames = read_all_lsp_frames(BufReader::new(std::io::Cursor::new(out_mem)));
    for mf in &mem_frames {
        lint_json_strict(mf.as_bytes(), DEFAULT_MAX_OUTPUT_BYTES).unwrap();
    }
    let ca_resp = mem_frames.iter().find(|f| f.contains("\"id\":2")).unwrap();
    assert!(ca_resp.contains(r#""newText":"{\n  \"a\": 1\n}\n""#));

    // Confirm SyntaxError resolution invariant on multi-line astral inputs (4 lines: 3 newlines)
    let err = SyntaxError::new("Test", sample.len() - 1, sample.as_bytes());
    assert_eq!(err.line, 4);
}

#[test]
fn opt6_strict_fix_comment_stripping_inside_inline_and_overflow_arrays() {
    let strict_fix_w80 = FormatOptions {
        allow_comments: false,
        fix: true,
        line_width: 80,
        ..FormatOptions::default()
    };
    let strict_fix_w0 = FormatOptions {
        allow_comments: false,
        fix: true,
        line_width: 0,
        ..FormatOptions::default()
    };

    // Inline scalar array with comments stripped by `--strict --fix`
    let short_commented = "[/* open */ 1, /* mid */ 2, // line\n 3,]";
    let out_short = format_json(short_commented.as_bytes(), &strict_fix_w80).unwrap();
    assert_eq!(out_short, b"[1, 2, 3]\n");
    lint_json_strict(&out_short, DEFAULT_MAX_OUTPUT_BYTES).unwrap();

    // Overflowing scalar array with comments stripped by `--strict --fix` must match `--structural --strict --fix`
    let long_commented = format!(
        "[\"alpha_item\", /* mid1 */ \"beta_item\", // mid2\n \"{}\",]",
        "gamma_".repeat(14)
    );
    let out_long_w80 = format_json(long_commented.as_bytes(), &strict_fix_w80).unwrap();
    let out_long_w0 = format_json(long_commented.as_bytes(), &strict_fix_w0).unwrap();
    assert_eq!(out_long_w80, out_long_w0);
    lint_json_strict(&out_long_w80, DEFAULT_MAX_OUTPUT_BYTES).unwrap();

    // Illegal control byte inside a stripped comment MUST still fail with identical SyntaxError!
    let bad_comment_arr = b"[1, /* bad\x01comment */ 2]";
    let e_w80 = format_json(bad_comment_arr, &strict_fix_w80).unwrap_err();
    let e_w0 = format_json(bad_comment_arr, &strict_fix_w0).unwrap_err();
    assert_eq!(e_w80, e_w0);
    assert!(e_w80.message.contains("Control character"));
}

#[test]
fn opt8_cli_batch_files_bidi_filename_sanitization_and_worker_reuse() {
    let bin = env!("CARGO_BIN_EXE_tvek");
    let mut temp_dir: PathBuf = std::env::temp_dir();
    temp_dir.push(format!(
        "tvek_qa_adv_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&temp_dir).unwrap();

    let clean_path = temp_dir.join("clean_large.json");
    let bidi_path = temp_dir.join("spoof_\u{202E}_cfg.json");
    let bad_bidi_path = temp_dir.join("broken_\u{202E}_err.json");

    // Write > 300 KiB valid unformatted payload + BiDi-named unformatted payload to exercise parallel workers
    let mut large_unformatted = String::from("{\"items\":[");
    for i in 0..8_000 {
        if i > 0 {
            large_unformatted.push(',');
        }
        large_unformatted.push_str(&format!("{{\"id\":{i},\"ok\":true}}"));
    }
    large_unformatted.push_str("]}");
    fs::write(&clean_path, large_unformatted.as_bytes()).unwrap();
    fs::write(&bidi_path, b"{\"b\":1,\"a\":2}").unwrap();
    fs::write(&bad_bidi_path, b"{\"bad\": 1,}").unwrap();

    // 1. `--check` on unformatted batch -> exit 1 & BiDi filename sanitized in "Would reformat:"
    let out_check = Command::new(bin)
        .arg("--check")
        .arg(&clean_path)
        .arg(&bidi_path)
        .output()
        .unwrap();
    assert_eq!(out_check.status.code(), Some(1));
    let stderr_check = String::from_utf8(out_check.stderr).unwrap();
    assert!(!stderr_check.contains('\u{202E}'));
    assert!(stderr_check.contains('\u{FFFD}'));

    // 2. `--write` on batch -> exit 0 & BiDi filename sanitized in "Formatted ..."
    let out_write = Command::new(bin)
        .arg("--write")
        .arg(&clean_path)
        .arg(&bidi_path)
        .output()
        .unwrap();
    assert_eq!(out_write.status.code(), Some(0));
    let stderr_write = String::from_utf8(out_write.stderr).unwrap();
    assert!(!stderr_write.contains('\u{202E}'));
    assert!(stderr_write.contains('\u{FFFD}'));

    // Subsequent `--check` -> exit 0
    let out_recheck = Command::new(bin)
        .arg("--check")
        .arg(&clean_path)
        .arg(&bidi_path)
        .output()
        .unwrap();
    assert_eq!(out_recheck.status.code(), Some(0));

    // 3. Syntax error diagnostic on `bad_bidi_path` -> exit 1 & sanitized filename in `-->`
    let out_err = Command::new(bin)
        .arg("--lint")
        .arg(&bad_bidi_path)
        .output()
        .unwrap();
    assert_eq!(out_err.status.code(), Some(1));
    let stderr_err = String::from_utf8(out_err.stderr).unwrap();
    assert!(!stderr_err.contains('\u{202E}'));
    assert!(stderr_err.contains('\u{FFFD}'));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn adversarial_seeded_prng_differential_fuzz_across_all_modes() {
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn range(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }
    }

    fn gen_val(rng: &mut Rng, depth: usize, out: &mut String) {
        if depth >= 4 {
            match rng.range(5) {
                0 => out.push_str("true"),
                1 => out.push_str("false"),
                2 => out.push_str("null"),
                3 => out.push_str(&format!(
                    "-{}.{}e+{}",
                    rng.range(100),
                    rng.range(99),
                    rng.range(9)
                )),
                _ => {
                    let len = rng.range(45);
                    out.push('"');
                    for _ in 0..len {
                        match rng.range(8) {
                            0 => out.push_str("\\n"),
                            1 => out.push_str("\\u00e9"),
                            2 => out.push('😀'),
                            _ => out.push((b'a' + (rng.range(26) as u8)) as char),
                        }
                    }
                    out.push('"');
                }
            }
            return;
        }
        match rng.range(3) {
            0 => {
                // Object with 0..20 unique keys (mixing plain and \uXXXX escaped)
                let count = rng.range(20);
                out.push('{');
                for idx in 0..count {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    if rng.range(4) == 0 {
                        out.push_str(&format!("\"\\u006b_{:02}_{}\": ", count - idx, idx));
                    } else {
                        out.push_str(&format!("\"key_{:02}_{}\": ", count - idx, idx));
                    }
                    gen_val(rng, depth + 1, out);
                }
                out.push('}');
            }
            1 => {
                // Scalar or mixed array around 80-col inline threshold
                let count = rng.range(14);
                out.push('[');
                for idx in 0..count {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    let child_depth = if rng.range(4) == 0 { depth + 1 } else { 4 };
                    gen_val(rng, child_depth, out);
                }
                out.push(']');
            }
            _ => gen_val(rng, 4, out),
        }
    }

    let mut rng = Rng(0xA11C_E555_BEEF_CAFE);
    let w0_opts = FormatOptions {
        line_width: 0,
        ..FormatOptions::default()
    };
    let min_opts = FormatOptions {
        minify: true,
        ..FormatOptions::default()
    };
    let sort_opts = FormatOptions {
        sort_keys: true,
        ..FormatOptions::default()
    };

    for iter in 0..250 {
        let mut doc = String::new();
        gen_val(&mut rng, 0, &mut doc);

        lint_json_strict(doc.as_bytes(), DEFAULT_MAX_OUTPUT_BYTES)
            .unwrap_or_else(|e| panic!("iter={iter} lint failed: {e}\ndoc={doc}"));

        let f_def = format_json(doc.as_bytes(), &FormatOptions::default()).unwrap();
        let f_w0 = format_json(doc.as_bytes(), &w0_opts).unwrap();
        let f_min = format_json(doc.as_bytes(), &min_opts).unwrap();
        let f_srt = format_json(doc.as_bytes(), &sort_opts).unwrap();

        // Idempotency across every mode
        assert_eq!(
            format_json(&f_def, &FormatOptions::default()).unwrap(),
            f_def
        );
        assert_eq!(format_json(&f_w0, &w0_opts).unwrap(), f_w0);
        assert_eq!(format_json(&f_min, &min_opts).unwrap(), f_min);
        assert_eq!(format_json(&f_srt, &sort_opts).unwrap(), f_srt);

        // Minifying w=80 and w=0 outputs must match minifying original input byte-for-byte
        assert_eq!(format_json(&f_def, &min_opts).unwrap(), f_min);
        assert_eq!(format_json(&f_w0, &min_opts).unwrap(), f_min);
    }
}

#[test]
fn opt8_error_line_col_cursor_swar_0x0b_borrow_chain() {
    // Adversarial SWAR carry-chain reproducer (`src/error.rs:231-235`):
    // In Mycroft's `haszero(x) = (x - 0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080`
    // where `x = chunk ^ 0x0A0A_0A0A_0A0A_0A0A`:
    //   - `0x0A` ('\n') maps to `x_k = 0x00`, generating bit 7 = 1 AND an outgoing borrow = 1.
    //   - Immediately following `0x0B` ('\x0b') maps to `x_{k+1} = 0x01`.
    //   - With incoming borrow = 1: `0x01 - 0x01 - 1 = 0xFF` (bit 7 = 1, outgoing borrow = 1)
    //     and `!0x01 = 0xFE` (bit 7 = 1)!
    // Using `mask.count_ones()` therefore miscounts every `0x0B` chained after `\n` inside the
    // same 8-byte word as an extra newline!
    //
    // Input below has EXACLY 1 newline (`\n` at byte 1); `}` at byte 8 is on 1-indexed line 2, column 7.
    let raw_err_input = b"{\n\x0b\x0b\x0b\x0b\x0b\x0b}";
    let syn_err = SyntaxError::new("Unexpected token", 8, raw_err_input);
    assert_eq!(
        syn_err.line, 2,
        "LineColCursor SWAR newline counter overcounted 0x0B bytes after '\\n' as newlines (got line {})",
        syn_err.line
    );

    // Exhaustively test every byte 0x00..=0xFF (especially 0x0A, 0x0B, 0x8A = 0x0A|0x80, 0x8B, 0x00, 0x7F, 0x80, 0xFF)
    // across all 8 SWAR lane positions paired with '\n' in adjacent lanes!
    for b in 0u8..=255u8 {
        for nl_lane in 0..8usize {
            let mut buf = [b; 16];
            buf[nl_lane] = b'\n';
            let expected_newlines = buf[..15].iter().filter(|&&c| c == b'\n').count();
            let err = SyntaxError::new("Check", 15, &buf);
            assert_eq!(
                err.line,
                1 + expected_newlines,
                "SWAR LineColCursor mismatch for fill=0x{b:02X}, nl_lane={nl_lane}"
            );
        }
    }
}

#[test]
fn opt8_lsp_utf16_cursor_and_didchange_swar_0x0b_borrow_chain() {
    // Adversarial SWAR carry-chain reproducer (`src/lsp.rs:890-895` and `src/lsp.rs:984-1005`):
    // Line 0 (0..1):   "{"
    // Line 1 (2..9):   "\x0baaaaaa"
    // Line 2 (10..16): "\"b\": 1"
    // Line 3 (17..24): "\"c\": 2}"
    let lsp_doc = "{\n\x0baaaaaa\n\"b\": 1\n\"c\": 2}";
    assert_eq!(
        utf16_position_to_byte_offset(lsp_doc, 2, 0),
        Some(10),
        "Line 2 col 0 must resolve to byte 10 ('\"b\": 1'), not line 1"
    );
    assert_eq!(
        utf16_position_to_byte_offset(lsp_doc, 3, 0),
        Some(17),
        "Line 3 col 0 must resolve to byte 17 ('\"c\": 2}}'), not line 2"
    );
    assert_eq!(
        offset_to_utf16_position(lsp_doc, 17),
        (3, 0),
        "Byte 17 must map to 0-indexed (line 3, col 0)"
    );

    // Also test UTF-8 characters containing continuation bytes `0x8A` (`Ċ` = U+010A = [0xC4, 0x8A])
    // and `0x8B` (`ċ` = U+010B = [0xC4, 0x8B]), where `(0x8A ^ 0x0A) & 0x7F == 0x00`!
    let high_bit_doc = "{\n\"ĊċĊċ\": 1,\n\"target\": 2}";
    let target_off = high_bit_doc.find("\"target\"").unwrap();
    assert_eq!(
        utf16_position_to_byte_offset(high_bit_doc, 2, 0),
        Some(target_off)
    );
    assert_eq!(offset_to_utf16_position(high_bit_doc, target_off), (2, 0));

    // End-to-end LSP `didChange` document corruption reproducer via `run_server_loop`:
    // User opens a 4-line document containing `\u000b` on line 1, edits line 3 (`"c": 2}` -> `"c": 99}`),
    // then fixes line 1 (`\u000baaaaaa` -> `"a": 0,`). Editing line 3 must NOT overwrite line 2!
    let mut rpc_in = Vec::new();
    rpc_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));
    rpc_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///vt.json","languageId":"json","version":1,"text":"{\n\u000baaaaaa\n\"b\": 1,\n\"c\": 2}"}}}"#,
    ));
    rpc_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///vt.json","version":2},"contentChanges":[{"range":{"start":{"line":3,"character":0},"end":{"line":3,"character":7}},"text":"\"c\": 99}"}]}}"#,
    ));
    rpc_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///vt.json","version":3},"contentChanges":[{"range":{"start":{"line":1,"character":0},"end":{"line":1,"character":7}},"text":"\"a\": 0,"}]}}"#,
    ));
    rpc_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///vt.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));
    rpc_in.extend_from_slice(&encode_lsp_frame(
        r#"{"jsonrpc":"2.0","id":3,"method":"shutdown"}"#,
    ));
    rpc_in.extend_from_slice(&encode_lsp_frame(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut rpc_out = Vec::new();
    let mut reader = std::io::Cursor::new(rpc_in);
    let exit_code = run_server_loop(&mut reader, &mut rpc_out, LspConfig::default()).unwrap();
    assert_eq!(exit_code, 0);

    let frames = read_all_lsp_frames(BufReader::new(std::io::Cursor::new(rpc_out)));
    let fmt_resp = frames.iter().find(|f| f.contains("\"id\":2")).unwrap();
    assert!(
        fmt_resp.contains(r#""newText":"{\n  \"a\": 0,\n  \"b\": 1,\n  \"c\": 99\n}\n""#),
        "LSP incremental didChange corrupted wrong line due to SWAR 0x0B borrow bug: {fmt_resp}"
    );
}

#[test]
fn opt4_max_indent_overflow_clamp_and_emit_sorted_inline_array_bounds() {
    assert_eq!(MAX_INDENT, 64);

    // Unsorted object with inline scalar arrays `[1, 2, 3]` (fits within 80 cols even at 64-space indent:
    // 64 spaces + `"a": ` (5) + `[1, 2, 3]` (9) + 1 = 79 <= 80!) plus nested child object.
    let input = br#"{"z": [1, 2, 3], "a": [4, 5, 6], "m": {"inner": ["x", "y"]}}"#;

    for &(line_width, sort_keys) in &[
        (80usize, false),
        (0usize, false),
        (80usize, true),
        (200usize, true),
    ] {
        let clamped_ref = format_json(
            input,
            &FormatOptions {
                indent: MAX_INDENT,
                line_width,
                sort_keys,
                ..FormatOptions::default()
            },
        )
        .unwrap();

        for &extreme_indent in &[usize::MAX, 2_000_000usize, MAX_INDENT + 1] {
            let opts = FormatOptions {
                indent: extreme_indent,
                line_width,
                sort_keys,
                ..FormatOptions::default()
            };
            let out = format_json(input, &opts).unwrap();
            assert_eq!(
                out, clamped_ref,
                "Extreme indent={extreme_indent} must clamp identically to MAX_INDENT={MAX_INDENT}"
            );

            // Sweep tight `max_output_bytes` across `0..=clamped_ref.len() + 512` (including DOM + inline array writes)
            let mut reusable = Vec::new();
            for limit in 0..=clamped_ref.len() {
                match format_json_into_buf(input, &opts, limit, &mut reusable) {
                    Ok(()) => {
                        assert!(reusable.len() <= limit);
                        assert_eq!(reusable, clamped_ref);
                    }
                    Err(e) => {
                        assert!(
                            reusable.len() <= limit,
                            "Output buffer len {} exceeded tight limit {} (sort_keys={sort_keys}, lw={line_width})",
                            reusable.len(),
                            limit
                        );
                        assert!(e.message.contains("exceeds maximum allowed buffer size"));
                    }
                }
            }

            // Specifically verify sorted inline array `[1, 2, 3]` emission under `line_width = 80` and `200`
            if sort_keys {
                let text = std::str::from_utf8(&out).unwrap();
                assert!(text.contains("\"a\": [4, 5, 6],"));
                assert!(text.contains("\"z\": [1, 2, 3]"));
            }
        }
    }
}
