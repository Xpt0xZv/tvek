use std::io::{BufReader, Cursor};

use tvek::lsp::{read_lsp_frame, run_server_loop, LspConfig};
use tvek::{format_json, FormatOptions};

fn frame_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("Content-Length: {}\r\n\r\n", payload.len()).into_bytes();
    out.extend_from_slice(payload);
    out
}

fn frame_str(json: &str) -> Vec<u8> {
    frame_bytes(json.as_bytes())
}

fn collect_output_frames(raw: &[u8]) -> Vec<String> {
    let mut cursor = Cursor::new(raw);
    let mut frames = Vec::new();
    while let Some(body) = read_lsp_frame(&mut cursor, 64 * 1024 * 1024).unwrap() {
        let s = String::from_utf8(body).expect("server must always emit valid UTF-8 JSON-RPC");
        // Every frame emitted by tvek must itself be strict RFC 8259 JSON
        tvek::lint_json_strict(s.as_bytes(), 64 * 1024 * 1024)
            .expect("server emitted invalid RFC 8259 JSON frame");
        frames.push(s);
    }
    assert_eq!(
        cursor.position() as usize,
        raw.len(),
        "trailing unframed bytes in server output"
    );
    frames
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// ============================================================================
// 1. RpcParser::parse_string Fast vs Escaped Paths, Surrogates, UTF-8 & Framing
// ============================================================================

#[test]
fn adversarial_rpc_parser_control_bytes_surrogates_utf8_and_eof() {
    let mut stream: Vec<u8> = Vec::new();

    // Initialize first so subsequent valid requests prove server state survives parse errors
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // A. Raw control bytes 0x00..=0x1F in unescaped and escaped JSON-RPC strings
    for ctrl in 0x00u8..=0x1Fu8 {
        // 1. Unescaped short string
        let mut raw_short = b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"".to_vec();
        raw_short.push(ctrl);
        raw_short.extend_from_slice(b"\"}\n");
        // Trim trailing \n so exact JSON body has raw control byte inside string
        raw_short.pop();
        stream.extend_from_slice(&frame_bytes(&raw_short));

        // 2. Unescaped after >64 ASCII bytes (crosses AVX2/NEON/SWAR 32-byte/8-byte lanes)
        let mut raw_simd = b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"".to_vec();
        raw_simd.extend_from_slice(&[b'a'; 73]);
        raw_simd.push(ctrl);
        raw_simd.extend_from_slice(b"\"}");
        stream.extend_from_slice(&frame_bytes(&raw_simd));

        // 3. Escaped string: valid escape `\n` followed by raw control byte (exercises escaped loop)
        let mut raw_esc_after = b"{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"\\n".to_vec();
        raw_esc_after.extend_from_slice(&[b'b'; 40]);
        raw_esc_after.push(ctrl);
        raw_esc_after.extend_from_slice(b"\"}");
        stream.extend_from_slice(&frame_bytes(&raw_esc_after));

        // 4. Escaped string > 4096 bytes (`SMALL_ESCAPED_STRING_PEEK_BYTES`) with raw control byte
        let mut raw_esc_large = b"{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"\\t".to_vec();
        raw_esc_large.extend_from_slice(&[b'x'; 4200]);
        raw_esc_large.push(ctrl);
        raw_esc_large.extend_from_slice(b"\"}");
        stream.extend_from_slice(&frame_bytes(&raw_esc_large));

        // 5. Invalid backslash + raw control byte (`\<ctrl>`)
        let mut raw_bad_bs = b"{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"\\".to_vec();
        raw_bad_bs.push(ctrl);
        raw_bad_bs.extend_from_slice(b"\"}");
        stream.extend_from_slice(&frame_bytes(&raw_bad_bs));
    }

    // B. Lone high/low surrogates & malformed \uXXXX escapes
    let bad_surrogate_frames: &[&[u8]] = &[
        br#"{"jsonrpc":"2.0","id":20,"method":"\uD800"}"#,
        br#"{"jsonrpc":"2.0","id":21,"method":"\uDBFF"}"#,
        br#"{"jsonrpc":"2.0","id":22,"method":"\uDC00"}"#,
        br#"{"jsonrpc":"2.0","id":23,"method":"\uDFFF"}"#,
        br#"{"jsonrpc":"2.0","id":24,"method":"\uD800x"}"#,
        br#"{"jsonrpc":"2.0","id":25,"method":"\uD800\n"}"#,
        br#"{"jsonrpc":"2.0","id":26,"method":"\uD800\u0041"}"#,
        br#"{"jsonrpc":"2.0","id":27,"method":"\uD800\uD800"}"#,
        br#"{"jsonrpc":"2.0","id":28,"method":"\uD83D\uFFFF"}"#,
        br#"{"jsonrpc":"2.0","id":29,"method":"\u12"}"#,
        br#"{"jsonrpc":"2.0","id":30,"method":"\u123G"}"#,
    ];
    for bad in bad_surrogate_frames {
        stream.extend_from_slice(&frame_bytes(bad));
    }

    // C. Invalid UTF-8 bytes in unescaped strings & adjacent to escapes (`\"`, `\n`, `\u0041`)
    let bad_utf8_frames: &[&[u8]] = &[
        b"{\"jsonrpc\":\"2.0\",\"id\":31,\"method\":\"\x80\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":32,\"method\":\"\xFF\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":33,\"method\":\"\xC0\x80\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":34,\"method\":\"\xED\xA0\x80\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":35,\"method\":\"\xC3\\\"valid\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":36,\"method\":\"\\\"\\n\xC3\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":37,\"method\":\"\\n\x80after\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":38,\"method\":\"\xF0\x9F\x9A\\n\"}",
        b"{\"jsonrpc\":\"2.0\",\"id\":39,\"method\":\"\\u0041\xED\xBF\xBF\"}",
    ];
    for bad in bad_utf8_frames {
        stream.extend_from_slice(&frame_bytes(bad));
    }

    let expected_parse_errors = (32 * 5) + bad_surrogate_frames.len() + bad_utf8_frames.len();

    // D. Valid surrogate pairs (`\uD83D\uDE80` = 🚀), escaped quotes/backslashes, >4 KiB & >64 KiB escaped strings,
    //    and >32 RPC nodes before an escaped string (`nodes_parsed > 32` branch)
    let long_tail = "z".repeat(70_000);
    let doc_json_escaped = format!(
        "{{\\\"rocket\\\":\\\"\\uD83D\\uDE80\\\",\\\"clef\\\":\\\"\\uD834\\uDD1E\\\",\\\"slashes\\\":\\\"\\\\\\\\\\\\\\\"\\\",\\\"tail\\\":\\\"{}\\\"}}",
        long_tail
    );
    let many_dummy_nodes = "[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33]";
    let open_valid = format!(
        r#"{{"jsonrpc":"2.0","extra":{},"method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///surrogate.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        many_dummy_nodes, doc_json_escaped
    );
    stream.extend_from_slice(&frame_str(&open_valid));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":99,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///surrogate.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":100,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = BufReader::with_capacity(512, Cursor::new(stream));
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
    assert_eq!(code, 0);

    let frames = collect_output_frames(&writer);
    // 1 initialize + expected_parse_errors + 1 didOpen publishDiagnostics + 1 formatting + 1 shutdown
    assert_eq!(frames.len(), 1 + expected_parse_errors + 3);
    for err_frame in &frames[1..1 + expected_parse_errors] {
        assert!(
            err_frame.contains(r#""code":-32700"#),
            "expected -32700 Parse error, got: {}",
            err_frame
        );
    }
    let diag_frame = &frames[1 + expected_parse_errors];
    assert!(diag_frame.contains(r#""diagnostics":[]"#));

    let fmt_frame = &frames[2 + expected_parse_errors];
    assert!(fmt_frame.contains("🚀"));
    assert!(fmt_frame.contains("𝄞"));
}

#[test]
fn adversarial_truncated_eof_and_forged_huge_content_length() {
    // 1. Truncated EOF mid-string inside a frame claiming exact length or cut short
    let body_incomplete = br#"{"jsonrpc":"2.0","id":1,"method":"initia"#;
    let mut truncated_frame = b"Content-Length: 80\r\n\r\n".to_vec();
    truncated_frame.extend_from_slice(body_incomplete);
    let mut r1 = Cursor::new(truncated_frame);
    let mut w1 = Vec::new();
    let err1 = run_server_loop(&mut r1, &mut w1, LspConfig::default()).unwrap_err();
    assert_eq!(err1.kind(), std::io::ErrorKind::UnexpectedEof);

    // 2. Valid Content-Length matching truncated JSON string (EOF inside parse_string) -> -32700 Parse error, clean exit 1 on stream EOF
    let truncated_json = frame_bytes(br#"{"jsonrpc":"2.0","id":1,"method":"unterminated"#);
    let mut r2 = Cursor::new(truncated_json);
    let mut w2 = Vec::new();
    let code2 = run_server_loop(&mut r2, &mut w2, LspConfig::default()).unwrap();
    assert_eq!(code2, 1);
    let frames2 = collect_output_frames(&w2);
    assert_eq!(frames2.len(), 1);
    assert!(frames2[0].contains(r#""code":-32700"#));

    // 3. Forged huge Content-Length within max_frame_size (e.g. 150 MiB) + immediate EOF:
    //    must NOT pre-allocate 150 MiB and must immediately fail with UnexpectedEof!
    let forged_within_cap = b"Content-Length: 157286400\r\n\r\n".to_vec();
    let mut r3 = Cursor::new(forged_within_cap);
    let mut w3 = Vec::new();
    let err3 = run_server_loop(&mut r3, &mut w3, LspConfig::default()).unwrap_err();
    assert_eq!(err3.kind(), std::io::ErrorKind::UnexpectedEof);

    // 4. Forged Content-Length exceeding max_frame_size (> 256 MiB) -> rejected at header check with InvalidData
    let forged_over_cap = b"Content-Length: 999999999\r\n\r\n{}".to_vec();
    let mut r4 = Cursor::new(forged_over_cap);
    let mut w4 = Vec::new();
    let err4 = run_server_loop(&mut r4, &mut w4, LspConfig::default()).unwrap_err();
    assert_eq!(err4.kind(), std::io::ErrorKind::InvalidData);
}

// ============================================================================
// 2. take_str Ownership, Incremental UTF-16 Edits & Exact Byte-Cap Accounting
// ============================================================================

#[test]
fn adversarial_incremental_edits_utf16_surrogates_and_exact_byte_cap_accounting() {
    // Configure tight max_input_bytes = 512 => max_aggregate = 1024 bytes
    let cfg = LspConfig {
        max_input_bytes: 512,
        ..LspConfig::default()
    };

    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // Doc A: uri = "file:///a.json" (14 bytes), initial text = `{"msg":"🚀_hello","n":1}`
    // Note: 🚀 is 4 UTF-8 bytes, 2 UTF-16 code units!
    let uri_a = "file:///a.json";
    let text_a0 = "{\"msg\":\"🚀_hello\",\"n\":1}";
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        uri_a,
        json_escape_str(text_a0)
    )));

    // Sequence of incremental edits on Doc A:
    // `{"msg":"` is 8 UTF-16 code units (0..8), `🚀` is 2 UTF-16 code units (8..10), `_hello` is 10..16.
    // Edit 1: Replace `_hello` (10..16) with `_🌍_world`
    // Edit 2: Insert `"extra":[1,2,3],` (16 ASCII chars) right after `{` (1..1)
    // Edit 3: Delete `_world` (was 13..19 after Edit 1; shifted +16 by Edit 2 => 29..35)
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":2}},"contentChanges":[{{"range":{{"start":{{"line":0,"character":10}},"end":{{"line":0,"character":16}}}},"text":"_🌍_world"}},{{"range":{{"start":{{"line":0,"character":1}},"end":{{"line":0,"character":1}}}},"text":"\"extra\":[1,2,3],"}},{{"range":{{"start":{{"line":0,"character":29}},"end":{{"line":0,"character":35}}}},"text":""}}]}}}}"#,
        uri_a
    )));

    // Format Doc A to prove stored text matches exact expected state with zero stale bytes
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"{}"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
        uri_a
    )));

    // Current Doc A text is `{"extra":[1,2,3],"msg":"🚀_🌍","n":1}`:
    // UTF-8 byte length = 1 + 16 + 7 + 4 + 1 + 4 + 8 = 41 bytes!
    // Entry cost of Doc A = 14 (uri_a) + 41 = 55 bytes.
    let expected_doc_a = "{\"extra\":[1,2,3],\"msg\":\"🚀_🌍\",\"n\":1}";
    assert_eq!(expected_doc_a.len(), 41);

    // Open Doc B: uri = "file:///b.json" (14 bytes), text = 500 bytes (`<= 512` max_input_bytes)
    // Entry cost of Doc B = 14 + 500 = 514 bytes. Total open = 55 + 514 = 569 bytes.
    let uri_b = "file:///b.json";
    let pad_b = "b".repeat(500 - 8); // `{"b":"..."}` = 8 + 492 = 500 bytes
    let text_b = format!("{{\"b\":\"{}\"}}", pad_b);
    assert_eq!(text_b.len(), 500);
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        uri_b,
        json_escape_str(&text_b)
    )));

    // Open Doc C filling EXACT remaining aggregate budget (`1024 - 569 = 455` bytes):
    // uri_c = "file:///c.json" (14 bytes) => text_c = 441 bytes! Total = 1024 bytes!
    let uri_c = "file:///c.json";
    let text_c = format!("{{\"c\":\"{}\"}}", "c".repeat(441 - 8));
    assert_eq!(uri_c.len() + text_c.len(), 455);
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        uri_c,
        json_escape_str(&text_c)
    )));

    // Attempt to open Doc D with even a tiny valid JSON (`{}` = 2 bytes + 14 uri = 16 bytes) -> MUST be rejected (`1024 + 16 > 1024`)!
    let uri_d = "file:///d.json";
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{{}}"}}}}}}"#,
        uri_d
    )));

    // Attempt to grow Doc C by +1 byte via incremental didChange (`1025 > 1024` aggregate cap) -> MUST be rejected & evict Doc C!
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":2}},"contentChanges":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":0}}}},"text":" "}}]}}}}"#,
        uri_c
    )));

    // Because Doc C (455 bytes) was evicted on rejected didChange, `total_open_bytes` MUST now be `569` (not leaked!),
    // so Doc D with exact entry cost `455` bytes (`14 + 441`) MUST now succeed (`569 + 455 == 1024`)!
    let text_d = format!("{{\"d\":\"{}\"}}", "d".repeat(441 - 8));
    assert_eq!(uri_d.len() + text_d.len(), 455);
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":2,"text":"{}"}}}}}}"#,
        uri_d,
        json_escape_str(&text_d)
    )));

    // Close Doc B (reclaims 514 bytes -> total = 55 + 455 = 510), then re-open Doc C (455 bytes -> total = 965 <= 1024)
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didClose","params":{{"textDocument":{{"uri":"{}"}}}}}}"#,
        uri_b
    )));
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":3,"text":"{}"}}}}}}"#,
        uri_c,
        json_escape_str(&text_c)
    )));

    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, cfg).unwrap();
    assert_eq!(code, 0);

    let frames = collect_output_frames(&writer);
    // Expected frames:
    // [0] initialize
    // [1] didOpen A -> diagnostics: []
    // [2] didChange A -> diagnostics: []
    // [3] formatting A -> exact formatted `expected_doc_a`
    // [4] didOpen B -> diagnostics: []
    // [5] didOpen C -> diagnostics: [] (exact 1024/1024 budget!)
    // [6] didOpen D -> REJECTED diagnostic ("Document exceeds maximum allowed size...")
    // [7] didChange C (+1 byte -> 1025) -> REJECTED diagnostic
    // [8] didOpen D (455 bytes after C's eviction) -> diagnostics: []
    // (didClose B emits 0 frames because B was clean!)
    // [9] didOpen C (455 bytes after B's close) -> diagnostics: []
    // [10] shutdown
    assert_eq!(frames.len(), 11, "unexpected frames: {:#?}", frames);
    assert!(frames[1].contains(r#""diagnostics":[]"#));
    assert!(frames[2].contains(r#""diagnostics":[]"#));

    let expected_fmt_a = String::from_utf8(
        format_json(expected_doc_a.as_bytes(), &FormatOptions::default()).unwrap(),
    )
    .unwrap();
    let expected_fmt_escaped = json_escape_str(&expected_fmt_a);
    assert!(
        frames[3].contains(&expected_fmt_escaped),
        "formatting output mismatch: got {}",
        frames[3]
    );

    assert!(frames[4].contains(r#""diagnostics":[]"#));
    assert!(frames[5].contains(r#""diagnostics":[]"#));
    assert!(frames[6].contains("Document exceeds maximum allowed size or open document capacity"));
    assert!(frames[7].contains("Document exceeds maximum allowed size or open document capacity"));
    assert!(frames[8].contains(r#""diagnostics":[]"#));
    assert!(frames[9].contains(r#""diagnostics":[]"#));
}

// ============================================================================
// 3. Pooled `fmt_buf` / `resp_buf` Zero-Tail-Leakage & >4 MiB Shrink Stress
// ============================================================================

#[test]
fn adversarial_pooled_scratch_buffers_large_to_tiny_and_jsonc_escapes_no_leak() {
    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // 1. Large document (~4.8 MiB input & >5.5 MiB formatted output -> exceeds MAX_RETAINED_SCRATCH_CAPACITY = 4 MiB)
    let mut big_doc = String::with_capacity(5_000_000);
    big_doc.push_str("{\"items\":[");
    for i in 0..55_000 {
        if i > 0 {
            big_doc.push(',');
        }
        big_doc.push_str(&format!(
            "{{\"idx\":{},\"payload\":\"LARGE_CANARY_SENTINEL_{:06}_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\"}}",
            i, i
        ));
    }
    big_doc.push_str("]}");
    assert!(big_doc.len() > 4_200_000);

    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///big.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(&big_doc)
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///big.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));

    // 2. Immediately follow with a tiny 7-byte document (`{"x":1}`) to detect any stale tail bytes in `fmt_buf` or `resp_buf`
    let tiny_doc = "{\"x\":1}";
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///tiny.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(tiny_doc)
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///tiny.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));

    // 3. JSONC document with comments + heavy quote/backslash/tab/newline/control-escape characters
    let jsonc_doc = "// header comment with \"quotes\" and \\slashes\\\n/* block comment */\n{\n    \"escaped\": \"quote:\\\" slash:\\\\ tab:\\t cr:\\r lf:\\n ctrl:\\u0001\\u001f rocket:🚀\"\n}\n";
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///tricky.jsonc","languageId":"jsonc","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(jsonc_doc)
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///tricky.jsonc"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));

    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":5,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
    assert_eq!(code, 0);

    let frames = collect_output_frames(&writer);
    // [0] init, [1] open big, [2] fmt big, [3] open tiny, [4] fmt tiny, [5] open jsonc, [6] fmt jsonc, [7] shutdown
    assert_eq!(frames.len(), 8);

    // Tiny formatting response MUST equal the exact expected JSON-RPC payload with ZERO `LARGE_CANARY_SENTINEL` bytes!
    assert!(!frames[4].contains("LARGE_CANARY_SENTINEL"));
    assert_eq!(
        frames[4],
        r#"{"jsonrpc":"2.0","id":3,"result":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":7}},"newText":"{\n  \"x\": 1\n}\n"}]}"#
    );

    // JSONC formatting response MUST match `format_json` byte-for-byte with zero stale bytes
    assert!(!frames[6].contains("LARGE_CANARY_SENTINEL"));
    let expected_jsonc_fmt =
        String::from_utf8(format_json(jsonc_doc.as_bytes(), &FormatOptions::default()).unwrap())
            .unwrap();
    let expected_jsonc_frame = format!(
        r#"{{"jsonrpc":"2.0","id":4,"result":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":5,"character":0}}}},"newText":"{}"}}]}}"#,
        json_escape_str(&expected_jsonc_fmt)
    );
    assert_eq!(frames[6], expected_jsonc_frame);
}

// ============================================================================
// 4. `didClose` Diagnostic State Machine Transitions (Cases a, b, c, d + e)
// ============================================================================

#[test]
fn adversarial_did_close_state_machine_all_transitions() {
    let cfg = LspConfig {
        max_input_bytes: 256,
        ..LspConfig::default()
    };

    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // Case (a): Clean didOpen -> didClose => 0 publishDiagnostics on didClose
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///case_a.json","languageId":"json","version":1,"text":"{\"ok\":true}"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///case_a.json"}}}"#,
    ));
    // Ping a request barrier so we know exact frame ordering per case
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":10,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///case_a.json"}}}"#,
    ));

    // Case (b): Clean didOpen -> broken didChange -> didClose => MUST emit clearing publishDiagnostics([]) on didClose
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///case_b.json","languageId":"json","version":1,"text":"{\"ok\":true}"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///case_b.json","version":2},"contentChanges":[{"text":"{\"broken\":true,}"}]}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///case_b.json"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":20,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///case_b.json"}}}"#,
    ));

    // Case (c): Broken didOpen -> fixed didChange -> didClose => 0 publishDiagnostics on didClose
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///case_c.json","languageId":"json","version":1,"text":"{\"broken\":1,}"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///case_c.json","version":2},"contentChanges":[{"text":"{\"broken\":1}"}]}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///case_c.json"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":30,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///case_c.json"}}}"#,
    ));

    // Case (d): Oversized rejected didOpen (> 256 bytes) -> didClose => MUST emit clearing publishDiagnostics([]) once,
    //           and a duplicate didClose after that MUST emit 0 notifications!
    let oversized_text = format!("{{\"big\":\"{}\"}}", "x".repeat(300));
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///case_d.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(&oversized_text)
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///case_d.json"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///case_d.json"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":40,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///case_d.json"}}}"#,
    ));

    // Case (e): Clean didOpen -> oversized rejected didChange -> didClose => MUST emit clearing publishDiagnostics([])
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///case_e.json","languageId":"json","version":1,"text":"{\"ok\":1}"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"file:///case_e.json","version":2}},"contentChanges":[{{"text":"{}"}}]}}}}"#,
        json_escape_str(&oversized_text)
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///case_e.json"}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":50,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, cfg).unwrap();
    assert_eq!(code, 0);

    let f = collect_output_frames(&writer);
    // Exact frame-by-frame verification:
    // [0] initialize
    // Case (a): [1] open_a ([]), NO close frame, [2] id:10
    // Case (b): [3] open_b ([]), [4] change_b ([err]), [5] close_b ([]), [6] id:20
    // Case (c): [7] open_c ([err]), [8] change_c ([]), NO close frame, [9] id:30
    // Case (d): [10] open_d ([size_err]), [11] close_d ([]), NO second close frame, [12] id:40
    // Case (e): [13] open_e ([]), [14] change_e ([size_err]), [15] close_e ([]), [16] shutdown id:50
    assert_eq!(f.len(), 17, "unexpected frame sequence: {:#?}", f);

    // Case (a)
    assert!(f[1].contains(r#""uri":"file:///case_a.json","diagnostics":[]"#));
    assert!(f[2].contains(r#""id":10,"result":[]"#));

    // Case (b)
    assert!(f[3].contains(r#""uri":"file:///case_b.json","diagnostics":[]"#));
    assert!(f[4].contains(r#""uri":"file:///case_b.json""#) && f[4].contains("Trailing comma"));
    assert!(f[5].contains(r#""uri":"file:///case_b.json","diagnostics":[]"#));
    assert!(f[6].contains(r#""id":20,"result":[]"#));

    // Case (c)
    assert!(f[7].contains(r#""uri":"file:///case_c.json""#) && f[7].contains("Trailing comma"));
    assert!(f[8].contains(r#""uri":"file:///case_c.json","diagnostics":[]"#));
    assert!(f[9].contains(r#""id":30,"result":[]"#));

    // Case (d)
    assert!(
        f[10].contains(r#""uri":"file:///case_d.json""#)
            && f[10].contains("Document exceeds maximum allowed size")
    );
    assert!(f[11].contains(r#""uri":"file:///case_d.json","diagnostics":[]"#));
    assert!(f[12].contains(r#""id":40,"result":[]"#));

    // Case (e)
    assert!(f[13].contains(r#""uri":"file:///case_e.json","diagnostics":[]"#));
    assert!(
        f[14].contains(r#""uri":"file:///case_e.json""#)
            && f[14].contains("Document exceeds maximum allowed size")
    );
    assert!(f[15].contains(r#""uri":"file:///case_e.json","diagnostics":[]"#));
    assert!(f[16].contains(r#""id":50,"result":null"#));
}

// ============================================================================
// 5. Post-Audit Remediations: \uXXXX-Inflated Strings, Multi-MiB Shrink & 2.5 MiB Warm Pool
// ============================================================================

fn hex_escape_all_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 6);
    for b in s.bytes() {
        out.push_str(&format!("\\u{:04x}", b));
    }
    out
}

#[test]
fn adversarial_unicode_escape_inflated_strings_trailing_ws_and_multi_element_arrays() {
    let cfg = LspConfig {
        max_input_bytes: 4096,
        ..LspConfig::default()
    };

    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // 1. Accepted `didOpen` with 6x `\u00XX`-inflated URI & body + 32 KiB of trailing frame whitespace
    let uri_clean = "file:///inflated_clean.json";
    let uri_clean_hex = hex_escape_all_ascii(uri_clean);
    let doc_clean = format!("{{\"key\":\"{}\"}}", "a".repeat(600));
    let doc_clean_hex = hex_escape_all_ascii(&doc_clean);
    let trailing_ws = " \t\r\n".repeat(8_192); // 32 KiB trailing RFC 8259 whitespace (within 72 KiB max_frame_size)
    let open_inflated_frame = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}{}"#,
        uri_clean_hex, doc_clean_hex, trailing_ws
    );
    stream.extend_from_slice(&frame_str(&open_inflated_frame));

    // 2. Rejected `didOpen` (> 4096 decoded bytes) with 6x `\u00XX`-inflated URI & body + trailing whitespace,
    //    then `didClose` with plain URI proving URI lookup & dirty-URI shrink/cleanup match identically
    let uri_rej = "file:///inflated_rejected.json";
    let uri_rej_hex = hex_escape_all_ascii(uri_rej);
    let doc_rej = format!("{{\"oversized\":\"{}\"}}", "b".repeat(4200));
    let doc_rej_hex = hex_escape_all_ascii(&doc_rej);
    let open_rej_frame = format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}{}"#,
        uri_rej_hex, doc_rej_hex, trailing_ws
    );
    stream.extend_from_slice(&frame_str(&open_rej_frame));
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didClose","params":{{"textDocument":{{"uri":"{}"}}}}}}"#,
        uri_rej
    )));

    // 3. Multi-element `RpcValue::Array` frame: 32 incremental `contentChanges` elements + 64-element array metadata,
    //    all using `\u0061`-style `\u00XX` escapes
    let mut changes_json = String::from("[");
    for i in 0..32 {
        if i > 0 {
            changes_json.push(',');
        }
        // Insert `\u0078` ('x') at `{"key":"` (col 8..8)
        changes_json.push_str(
            r#"{"range":{"start":{"line":0,"character":8},"end":{"line":0,"character":8}},"text":"\u0078"}"#,
        );
    }
    changes_json.push(']');

    let mut arr_meta = String::from("[");
    for i in 0..64 {
        if i > 0 {
            arr_meta.push(',');
        }
        arr_meta.push('"');
        arr_meta.push_str(&hex_escape_all_ascii(&format!("elem_{:03}", i)));
        arr_meta.push('"');
    }
    arr_meta.push(']');

    let multi_arr_change = format!(
        r#"{{"jsonrpc":"2.0","meta":{},"method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":2}},"contentChanges":{}}}}}"#,
        arr_meta, uri_clean_hex, changes_json
    );
    stream.extend_from_slice(&frame_str(&multi_arr_change));

    // Verify exact final text (`32` prepended 'x' + `600` 'a') via formatting
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"{}"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
        uri_clean
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":3,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, cfg).unwrap();
    assert_eq!(code, 0);

    let frames = collect_output_frames(&writer);
    // [0] init, [1] open clean ([]), [2] open rej ([err]), [3] close rej ([]), [4] change clean ([]), [5] fmt clean, [6] shutdown
    assert_eq!(frames.len(), 7, "unexpected frames: {:#?}", frames);
    assert!(frames[1].contains(r#""diagnostics":[]"#));
    assert!(frames[2].contains("Document exceeds maximum allowed size"));
    assert!(frames[3].contains(r#""uri":"file:///inflated_rejected.json","diagnostics":[]"#));
    assert!(frames[4].contains(r#""diagnostics":[]"#));

    let expected_doc = format!("{{\"key\":\"{}{}\"}}", "x".repeat(32), "a".repeat(600));
    let expected_fmt =
        String::from_utf8(format_json(expected_doc.as_bytes(), &FormatOptions::default()).unwrap())
            .unwrap();
    assert!(frames[5].contains(&json_escape_str(&expected_fmt)));
}

#[test]
fn adversarial_multi_mib_did_open_shrunk_to_empty_object_across_uris() {
    // Configure max_input_bytes = 3 MiB => max_aggregate = 6 MiB
    let mib = 1024 * 1024;
    let cfg = LspConfig {
        max_input_bytes: 3 * mib,
        ..LspConfig::default()
    };

    // Build a single 2.2 MiB single-line JSON document: `{"blob":"aaaa..."}`
    let payload_len = 2_200_000;
    let big_doc = format!("{{\"blob\":\"{}\"}}", "a".repeat(payload_len));
    let big_utf16_len = big_doc.len(); // pure ASCII => byte len == UTF-16 len
    let big_escaped = json_escape_str(&big_doc);

    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // Open 6 distinct URIs at 2.2 MiB each, immediately shrinking each to `"{}"` via incremental didChange
    // before opening the next. Without proper byte-accounting & capacity shrinking on incremental shrink,
    // retaining 6 * 2.2 MiB = 13.2 MiB would blow past the 6 MiB aggregate budget or retain huge spare capacity.
    for idx in 0..6 {
        let uri = format!("file:///shrunk_{}.json", idx);
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            uri, big_escaped
        )));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":2}},"contentChanges":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":{}}}}},"text":"{{}}"}}]}}}}"#,
            uri, big_utf16_len
        )));
    }

    // With all 6 shrunk documents still open (`6 * 24 == 144` bytes total), open TWO full 2.2 MiB documents
    // simultaneously (`144 + 4.4 MiB < 6 MiB` aggregate cap) -> both MUST succeed!
    for idx in 0..2 {
        let uri = format!("file:///active_big_{}.json", idx);
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            uri, big_escaped
        )));
    }

    // Attempting a THIRD simultaneous 2.2 MiB document (`144 + 6.6 MiB > 6 MiB` aggregate cap) MUST be rejected!
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///overflow_big.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        big_escaped
    )));

    // Verify formatting one of the shrunk documents produces exact `"{}\n"` with zero stale `aaaa` bytes
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///shrunk_3.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":3,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, cfg).unwrap();
    assert_eq!(code, 0);

    let frames = collect_output_frames(&writer);
    // [0] init + 6*(open + change = 12) + 2*(open active_big) + 1*(rejected overflow) + [16] fmt shrunk_3 + [17] shutdown = 18
    assert_eq!(frames.len(), 18);
    for clean_frame in &frames[1..15] {
        assert!(clean_frame.contains(r#""diagnostics":[]"#));
    }
    assert!(frames[15].contains("Document exceeds maximum allowed size"));
    assert_eq!(
        frames[16],
        r#"{"jsonrpc":"2.0","id":2,"result":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":2}},"newText":"{}\n"}]}"#
    );
}

#[test]
fn adversarial_2_5_mib_formatting_warm_pool_repeated_turns_exact_output() {
    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // Step 1: Prime `resp_buf` with a ~1.65 MiB document so `resp_buf.capacity()` lands in `(2 MiB, 4 MiB)`
    let mut prime_doc = String::with_capacity(1_800_000);
    prime_doc.push_str("{\"prime\":[");
    for i in 0..36_000 {
        if i > 0 {
            prime_doc.push(',');
        }
        prime_doc.push_str(&format!(
            "{{\"id\":{},\"v\":\"PRIME_VAL_{:05}_ABCDEFGHIJ\"}}",
            i, i
        ));
    }
    prime_doc.push_str("]}");
    assert!(prime_doc.len() > 1_500_000 && prime_doc.len() < 2_000_000);

    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///prime.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(&prime_doc)
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///prime.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));

    // Step 2: Open a ~2.45 MiB document whose formatted + JSON-escaped response is ~3.7 MiB (`<= 4 MiB` cap),
    // and format it repeatedly across 4 turns to verify `prepare_pooled_resp_buf` stays warm without corrupting output.
    let mut warm_doc = String::with_capacity(2_600_000);
    warm_doc.push_str("{\"records\":[");
    for i in 0..37_500 {
        if i > 0 {
            warm_doc.push(',');
        }
        warm_doc.push_str(&format!(
            "{{\"seq\":{},\"tag\":\"WARM_2P5_MIB_RECORD_{:05}_0123456789ABCDEF\"}}",
            i, i
        ));
    }
    warm_doc.push_str("]}");
    assert!(
        warm_doc.len() > 2_400_000 && warm_doc.len() < 2_750_000,
        "unexpected warm_doc len: {}",
        warm_doc.len()
    );

    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///warm25.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(&warm_doc)
    )));

    for req_id in 10..14 {
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"file:///warm25.json"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
            req_id
        )));
    }

    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
    assert_eq!(code, 0);

    let frames = collect_output_frames(&writer);
    // [0] init, [1] open prime, [2] fmt prime, [3] open warm25, [4..8] 4x fmt warm25, [8] shutdown
    assert_eq!(frames.len(), 9);

    let expected_warm_fmt =
        String::from_utf8(format_json(warm_doc.as_bytes(), &FormatOptions::default()).unwrap())
            .unwrap();
    let expected_escaped = json_escape_str(&expected_warm_fmt);
    assert!(expected_escaped.len() > 2_800_000 && expected_escaped.len() < 4 * 1024 * 1024);

    for (idx, req_id) in (10..14).enumerate() {
        let frame = &frames[4 + idx];
        assert!(!frame.contains("PRIME_VAL_"));
        let expected_frame = format!(
            r#"{{"jsonrpc":"2.0","id":{},"result":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":{}}}}},"newText":"{}"}}]}}"#,
            req_id,
            warm_doc.len(),
            expected_escaped
        );
        assert_eq!(frame, &expected_frame, "mismatch on warm turn {}", idx);
    }
}

// ============================================================================
// 6. F-b36f8b39 High-Escape (2 MiB, 4 MiB] Boundary & Dynamic Version Lockstep
// ============================================================================

#[test]
fn adversarial_f_b36f8b39_high_escape_2_to_4_mib_cold_and_post_shrink() {
    // Construct a ~2.40 MiB 4-space-indented object with 68,000 short keys and quote/backslash-heavy
    // values (~40% JSON escape expansion > 25% heuristic) so:
    // - input len  ~= 2.40 MiB
    // - fmt_buf    ~= 2.27 MiB
    // - needed     ~= 2.84 MiB in (2 MiB, 4 MiB]
    // - resp_buf   ~= 3.18 MiB (> needed, yet <= 4 MiB MAX_RETAINED_SCRATCH_CAPACITY!)
    let num_keys = 68_000usize;
    let mut hi_esc_doc = String::with_capacity(2_600_000);
    hi_esc_doc.push_str("{\n");
    for i in 0..num_keys {
        hi_esc_doc.push_str(&format!(
            "    \"k{:05}\": \"\\\"\\\"\\\"\\\"\\n_01234567\"",
            i
        ));
        if i + 1 < num_keys {
            hi_esc_doc.push_str(",\n");
        } else {
            hi_esc_doc.push('\n');
        }
    }
    hi_esc_doc.push_str("}\n");

    let mib = 1024 * 1024;
    assert!(
        hi_esc_doc.len() >= 23 * mib / 10 && hi_esc_doc.len() <= 25 * mib / 10,
        "expected ~2.3-2.5 MiB input, got {} bytes",
        hi_esc_doc.len()
    );

    let expected_fmt =
        String::from_utf8(format_json(hi_esc_doc.as_bytes(), &FormatOptions::default()).unwrap())
            .unwrap();
    let expected_escaped = json_escape_str(&expected_fmt);
    assert!(
        expected_escaped.len() > (expected_fmt.len() * 135) / 100,
        "expected >35% JSON escape expansion ({} vs {})",
        expected_escaped.len(),
        expected_fmt.len()
    );
    assert!(
        expected_escaped.len() > 3 * mib && expected_escaped.len() < 4 * mib,
        "expected escaped output in (3 MiB, 4 MiB), got {}",
        expected_escaped.len()
    );

    // Oversized >4.5 MiB document to trigger post-turn shrink down to 256 KiB
    let mut shrink_trigger_doc = String::with_capacity(4_800_000);
    shrink_trigger_doc.push_str("{\"canary\":[");
    for i in 0..55_000 {
        if i > 0 {
            shrink_trigger_doc.push(',');
        }
        shrink_trigger_doc.push_str(&format!(
            "{{\"n\":{},\"s\":\"POST_SHRINK_CANARY_SENTINEL_{:05}_XXXXXXXXXXXXXXXXXXXXXXXXXXXX\"}}",
            i, i
        ));
    }
    shrink_trigger_doc.push_str("]}");
    assert!(shrink_trigger_doc.len() > 4 * mib);

    let mut stream: Vec<u8> = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));

    // Phase 1: Cold start -> open high-escape doc -> format 3 times back-to-back
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///hiesc.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(&hi_esc_doc)
    )));
    for req_id in [10, 11, 12] {
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"file:///hiesc.json"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
            req_id
        )));
    }

    // Phase 2: Open & format >4 MiB doc so `reset_after_turn` shrinks `fmt_buf` & `resp_buf` to 256 KiB, then close it
    stream.extend_from_slice(&frame_str(&format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///huge_canary.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
        json_escape_str(&shrink_trigger_doc)
    )));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":20,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///huge_canary.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///huge_canary.json"}}}"#,
    ));

    // Phase 3: Post-shrink -> format high-escape (2 MiB, 4 MiB] doc 3 more times + tiny doc check
    for req_id in [30, 31, 32] {
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"file:///hiesc.json"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
            req_id
        )));
    }
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
    assert_eq!(code, 0);

    let frames = collect_output_frames(&writer);
    // [0] init, [1] open hiesc, [2..5] fmt 10..12, [5] open huge, [6] fmt huge, (close huge = 0 frames), [7..10] fmt 30..32, [10] shutdown
    assert_eq!(frames.len(), 11);

    let end_line = num_keys + 2; // `{\n` + 68_000 lines + `}\n` => line 68_002, col 0
    for &(frame_idx, req_id) in &[
        (2usize, 10usize),
        (3, 11),
        (4, 12),
        (7, 30),
        (8, 31),
        (9, 32),
    ] {
        let f = &frames[frame_idx];
        assert!(
            !f.contains("POST_SHRINK_CANARY_SENTINEL"),
            "canary leaked into frame {}",
            frame_idx
        );
        let expected_frame = format!(
            r#"{{"jsonrpc":"2.0","id":{},"result":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":{},"character":0}}}},"newText":"{}"}}]}}"#,
            req_id, end_line, expected_escaped
        );
        assert_eq!(f, &expected_frame, "mismatch on req_id {}", req_id);
    }
}

fn toml_section<'a>(content: &'a str, header: &str) -> &'a str {
    let mut in_section = false;
    let mut start = 0usize;
    let mut offset = 0usize;
    for line in content.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section {
                return &content[start..offset];
            }
            if trimmed == header {
                in_section = true;
                start = offset + line.len();
            }
        }
        offset += line.len();
    }
    if in_section {
        &content[start..]
    } else {
        panic!("missing TOML section {header}");
    }
}

fn nested_array_bomb(depth: usize, copies: usize, trailing_comma: bool) -> String {
    let mut unit = String::with_capacity(depth * 2 + 1);
    for _ in 0..depth {
        unit.push('[');
    }
    unit.push('0');
    for _ in 0..depth {
        unit.push(']');
    }

    let mut doc = String::with_capacity(copies * (unit.len() + 1) + 3);
    doc.push('[');
    for i in 0..copies {
        if i > 0 {
            doc.push(',');
        }
        doc.push_str(&unit);
    }
    if trailing_comma {
        doc.push(',');
    }
    doc.push(']');
    doc
}

#[test]
fn adversarial_version_lockstep() {
    let ver = env!("CARGO_PKG_VERSION");
    let parts: Vec<&str> = ver.split('.').collect();
    assert_eq!(parts.len(), 3, "CARGO_PKG_VERSION must be X.Y.Z, got {ver}");
    assert!(
        parts.iter().all(|p| !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && (p.len() == 1 || !p.starts_with('0'))),
        "CARGO_PKG_VERSION segments must be canonical numeric SemVer identifiers, got {ver}"
    );

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let pyproject_toml = std::fs::read_to_string(root.join("pyproject.toml")).unwrap();
    let readme_md = std::fs::read_to_string(root.join("README.md")).unwrap();

    let expected_ver_line = format!(r#"version = "{ver}""#);
    let package_section = toml_section(&cargo_toml, "[package]");
    let project_section = toml_section(&pyproject_toml, "[project]");

    assert!(
        package_section
            .lines()
            .any(|l| l.trim() == expected_ver_line),
        "Cargo.toml [package] missing exact {expected_ver_line}"
    );
    assert!(
        project_section
            .lines()
            .any(|l| l.trim() == expected_ver_line),
        "pyproject.toml [project] missing exact {expected_ver_line}"
    );
    let expected_readme_ver = format!("tvek {ver}");
    assert!(
        readme_md.contains(&expected_readme_ver),
        "README.md missing `{expected_readme_ver}` --version documentation"
    );

    // Also verify LSP `initialize` reports `serverInfo.version == env!("CARGO_PKG_VERSION")`
    let mut stream = Vec::new();
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));
    stream.extend_from_slice(&frame_str(
        r#"{"jsonrpc":"2.0","id":2,"method":"shutdown","params":null}"#,
    ));
    stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

    let mut reader = Cursor::new(stream);
    let mut writer = Vec::new();
    let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
    assert_eq!(code, 0);
    let frames = collect_output_frames(&writer);
    let expected_server_info = format!(r#""serverInfo":{{"name":"tvek","version":"{ver}"}}"#);
    assert!(
        frames[0].contains(&expected_server_info),
        "unexpected initialize serverInfo: {}",
        frames[0]
    );
}

// ============================================================================
// 7. F-3b9e60aa Output Ceiling, F-1e57b4a8 (2 MiB, 4 MiB] Pre-Warm & Notices
// ============================================================================

#[test]
fn adversarial_f_3b9e60aa_lsp_max_output_bytes_ceiling_and_clamp() {
    let mib = 1024 * 1024;
    let kib = 1024;

    // A. `maxSize: 104857599` (1 byte below DEFAULT_MAX_INPUT_BYTES) must still clamp
    //    `max_out` to `min(maxSize * 4, 256 MiB) == 256 MiB` and reject expansions > 256 MiB
    //    without panicking or corrupting subsequent turns.
    {
        // Depth 501 (within MAX_DEPTH 512) with tabSize=64 expands each depth-500 nested array
        // to ~15.97 MB; 18 copies is ~18 KiB input -> ~287 MB (> 256 MiB) output.
        let bomb_256m = nested_array_bomb(500, 18, false);
        assert!(bomb_256m.len() < 20 * kib);

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"maxSize":104857599}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///bomb256.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&bomb_256m)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":10,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///bomb256.json"},"options":{"tabSize":64,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///bomb256.json"}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ok.json","languageId":"json","version":1,"text":"{\"z\":1}"}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":11,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///ok.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
        ));
        stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(stream);
        let mut writer = Vec::new();
        let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(code, 0);

        let frames = collect_output_frames(&writer);
        // [0] init, [1] diag bomb, [2] fmt bomb -> [], [3] diag ok, [4] fmt ok, [5] shutdown
        assert_eq!(frames.len(), 6);
        assert!(frames[1].contains(r#""diagnostics":[]"#));
        assert_eq!(frames[2], r#"{"jsonrpc":"2.0","id":10,"result":[]}"#);
        assert!(frames[3].contains(r#""diagnostics":[]"#));
        assert_eq!(
            frames[4],
            r#"{"jsonrpc":"2.0","id":11,"result":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":7}},"newText":"{\n  \"z\": 1\n}\n"}]}"#
        );
    }

    // B. `maxSize: 524288` (512 KiB -> 2 MiB output cap) must reject a compact array that
    //    expands > 2 MiB on both `formatting` and `codeAction`, returning `[]` cleanly while
    //    keeping the session alive for subsequent valid and auto-fixable documents.
    {
        // 30 copies of depth-200 nested arrays = ~12 KiB input -> ~2.28 MiB formatted output (indent=2).
        let bomb_2m = nested_array_bomb(200, 30, false);
        let bomb_2m_fix = nested_array_bomb(200, 30, true);
        let expanded = format_json(bomb_2m.as_bytes(), &FormatOptions::default()).unwrap();
        assert!(
            expanded.len() > 2 * mib,
            "expected > 2 MiB expansion, got {} bytes",
            expanded.len()
        );
        assert!(tvek::format_json_with_limit(
            bomb_2m.as_bytes(),
            &FormatOptions::default(),
            2 * mib
        )
        .is_err());

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"maxSize":524288}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///fmt2m.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&bomb_2m)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":10,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fmt2m.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///fix2m.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&bomb_2m_fix)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":11,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///fix2m.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"context":{"diagnostics":[]}}}"#,
        ));
        // Confirm session survives with normal formatting + quickfix turns
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///after.json","languageId":"json","version":1,"text":"{\"a\":1}"}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":12,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///after.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///after_fix.json","languageId":"json","version":1,"text":"{\"b\":2,}"}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":13,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///after_fix.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"context":{"diagnostics":[]}}}"#,
        ));
        // Oversized input (524289 bytes > 512 KiB) must be rejected cleanly on didOpen
        let over_input = format!("\"{}\"", "x".repeat(524_287));
        assert_eq!(over_input.len(), 524_289);
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///over.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&over_input)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":14,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///over.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
        ));
        stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(stream);
        let mut writer = Vec::new();
        let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(code, 0);

        let frames = collect_output_frames(&writer);
        // [0] init, [1] diag fmt2m, [2] fmt fmt2m, [3] diag fix2m, [4] codeAction fix2m,
        // [5] diag after, [6] fmt after, [7] diag after_fix, [8] codeAction after_fix,
        // [9] diag over, [10] fmt over, [11] shutdown
        assert_eq!(frames.len(), 12);
        assert!(frames[1].contains(r#""diagnostics":[]"#));
        assert_eq!(frames[2], r#"{"jsonrpc":"2.0","id":10,"result":[]}"#);
        assert!(frames[3].contains("Trailing comma"));
        assert_eq!(frames[4], r#"{"jsonrpc":"2.0","id":11,"result":[]}"#);
        assert!(frames[5].contains(r#""diagnostics":[]"#));
        assert_eq!(
            frames[6],
            r#"{"jsonrpc":"2.0","id":12,"result":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":7}},"newText":"{\n  \"a\": 1\n}\n"}]}"#
        );
        assert!(frames[7].contains("Trailing comma"));
        assert_eq!(
            frames[8],
            r#"{"jsonrpc":"2.0","id":13,"result":[{"title":"Fix JSON syntax issues (tvek)","kind":"quickfix","isPreferred":true,"edit":{"changes":{"file:///after_fix.json":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":8}},"newText":"{\n  \"b\": 2\n}\n"}]}}}]}"#
        );
        assert!(frames[9].contains("exceeds"));
        assert_eq!(frames[10], r#"{"jsonrpc":"2.0","id":14,"result":[]}"#);
    }

    // C. Lower 64 KiB clamp: `maxSize: 10000` (4x = 40,000 < 65,536) must still allow a ~50 KiB
    //    expansion while rejecting a ~75 KiB (> 64 KiB) expansion.
    {
        let fits_64k = nested_array_bomb(160, 1, false); // ~50.6 KiB formatted (indent=2)
        let over_64k = nested_array_bomb(200, 1, false); // ~79.2 KiB formatted (indent=2)
        let fits_out = format_json(fits_64k.as_bytes(), &FormatOptions::default()).unwrap();
        let over_out = format_json(over_64k.as_bytes(), &FormatOptions::default()).unwrap();
        assert!(fits_out.len() > 40_000 && fits_out.len() <= 64 * kib);
        assert!(over_out.len() > 64 * kib);
        let fits_escaped = json_escape_str(std::str::from_utf8(&fits_out).unwrap());

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"maxSize":10000}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///fits64k.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&fits_64k)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":10,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fits64k.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///over64k.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&over_64k)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":11,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///over64k.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
        ));
        stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(stream);
        let mut writer = Vec::new();
        let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(code, 0);

        let frames = collect_output_frames(&writer);
        assert_eq!(frames.len(), 6);
        let expected_fits = format!(
            r#"{{"jsonrpc":"2.0","id":10,"result":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":{}}}}},"newText":"{}"}}]}}"#,
            fits_64k.len(),
            fits_escaped
        );
        assert_eq!(frames[2], expected_fits);
        assert_eq!(frames[4], r#"{"jsonrpc":"2.0","id":11,"result":[]}"#);
    }
}

#[test]
fn adversarial_f_1e57b4a8_pretty_expansion_2_to_4_mib_and_minify_and_3mib_cap() {
    let mib = 1024 * 1024;
    // Build ~2.01 MiB minified JSON objects that pretty-print to ~3.46 MiB (> 1.25x input, <= 4 MiB)
    // so `prepare_pooled_fmt_buf` enters the (2 MiB, 4 MiB] pre-warm path across repeated turns.
    let num_entries = 117_000usize;
    let mut minified = String::with_capacity(num_entries * 18 + 2);
    minified.push('{');
    for i in 0..num_entries {
        if i > 0 {
            minified.push(',');
        }
        minified.push_str(&format!(r#""k{:06}":{{"x":1}}"#, i));
    }
    let mut minified_fix = minified.clone();
    minified.push('}');
    minified_fix.push_str(",}");

    assert!(
        minified.len() >= 19 * mib / 10 && minified.len() <= 21 * mib / 10,
        "expected ~2.0 MiB minified input, got {} bytes",
        minified.len()
    );
    let est = minified.len() + minified.len() / 4 + 16;
    assert!(
        est > 2 * mib && est <= 4 * mib,
        "expected est in (2 MiB, 4 MiB], got {} bytes",
        est
    );

    let expected_pretty =
        String::from_utf8(format_json(minified.as_bytes(), &FormatOptions::default()).unwrap())
            .unwrap();
    assert!(
        expected_pretty.len() > (minified.len() * 125) / 100
            && expected_pretty.len() >= 32 * mib / 10
            && expected_pretty.len() <= 36 * mib / 10,
        "expected ~3.2-3.6 MiB (>1.25x) pretty output, got {} bytes (input {})",
        expected_pretty.len(),
        minified.len()
    );
    assert!(expected_pretty.len() <= 4 * mib);
    let expected_pretty_escaped = json_escape_str(&expected_pretty);

    // A. Default max_out (256 MiB -> fmt_buf pre-warms to 4 MiB): repeated formatting & codeAction turns
    {
        let mut stream = Vec::new();
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///expand.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&minified)
        )));
        for req_id in [10, 11, 12] {
            stream.extend_from_slice(&frame_str(&format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"file:///expand.json"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#
            )));
        }
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///expand_fix.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&minified_fix)
        )));
        for req_id in [20, 21, 22] {
            stream.extend_from_slice(&frame_str(&format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"method":"textDocument/codeAction","params":{{"textDocument":{{"uri":"file:///expand_fix.json"}},"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":0}}}},"context":{{"diagnostics":[]}}}}}}"#
            )));
        }
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
        ));
        stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(stream);
        let mut writer = Vec::new();
        let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(code, 0);

        let frames = collect_output_frames(&writer);
        // [0] init, [1] diag expand, [2..5] fmt 10..12, [5] diag expand_fix, [6..9] codeAction 20..22, [9] shutdown
        assert_eq!(frames.len(), 10);
        assert!(frames[1].contains(r#""diagnostics":[]"#));
        for (idx, req_id) in [(2usize, 10usize), (3, 11), (4, 12)] {
            let expected = format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"result":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":{}}}}},"newText":"{expected_pretty_escaped}"}}]}}"#,
                minified.len()
            );
            assert_eq!(
                frames[idx], expected,
                "formatting mismatch on req_id {req_id}"
            );
        }
        assert!(frames[5].contains("Trailing comma"));
        for (idx, req_id) in [(6usize, 20usize), (7, 21), (8, 22)] {
            let expected = format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"result":[{{"title":"Fix JSON syntax issues (tvek)","kind":"quickfix","isPreferred":true,"edit":{{"changes":{{"file:///expand_fix.json":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":{}}}}},"newText":"{expected_pretty_escaped}"}}]}}}}}}]}}"#,
                minified_fix.len()
            );
            assert_eq!(
                frames[idx], expected,
                "codeAction mismatch on req_id {req_id}"
            );
        }
    }

    // B. Constrained `maxSize: 786432` (768 KiB -> `max_out = 3 MiB`): reject ~3.34 MiB expansion
    //    and accept ~2.55 MiB expansion cleanly across repeated turns.
    {
        let over_3m = nested_array_bomb(200, 42, false); // ~16.8 KiB -> ~3.34 MiB (> 3 MiB)
        let over_3m_fix = nested_array_bomb(200, 42, true);
        let fits_3m = nested_array_bomb(200, 32, false); // ~12.8 KiB -> ~2.55 MiB (<= 3 MiB)
        let over_3m_out = format_json(over_3m.as_bytes(), &FormatOptions::default()).unwrap();
        let fits_3m_out = format_json(fits_3m.as_bytes(), &FormatOptions::default()).unwrap();
        assert!(over_3m_out.len() > 3 * mib);
        assert!(fits_3m_out.len() > 2 * mib && fits_3m_out.len() <= 3 * mib);
        let fits_3m_escaped = json_escape_str(std::str::from_utf8(&fits_3m_out).unwrap());

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"maxSize":786432}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///over3m.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&over_3m)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":10,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///over3m.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///over3m_fix.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&over_3m_fix)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":11,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///over3m_fix.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"context":{"diagnostics":[]}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///fits3m.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&fits_3m)
        )));
        for req_id in [12, 13] {
            stream.extend_from_slice(&frame_str(&format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"file:///fits3m.json"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#
            )));
        }
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
        ));
        stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(stream);
        let mut writer = Vec::new();
        let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(code, 0);

        let frames = collect_output_frames(&writer);
        // [0] init, [1] diag over3m, [2] fmt over3m, [3] diag over3m_fix, [4] codeAction over3m_fix,
        // [5] diag fits3m, [6] fmt 12, [7] fmt 13, [8] shutdown
        assert_eq!(frames.len(), 9);
        assert_eq!(frames[2], r#"{"jsonrpc":"2.0","id":10,"result":[]}"#);
        assert_eq!(frames[4], r#"{"jsonrpc":"2.0","id":11,"result":[]}"#);
        for (idx, req_id) in [(6usize, 12usize), (7, 13)] {
            let expected = format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"result":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":{}}}}},"newText":"{fits_3m_escaped}"}}]}}"#,
                fits_3m.len()
            );
            assert_eq!(frames[idx], expected);
        }
    }

    // C. `minify: true` mode on the ~2.01 MiB / ~3.46 MiB docs exercises the early-return path
    //    in `prepare_pooled_fmt_buf` across repeated `formatting` and `codeAction` turns.
    {
        let pretty_lines = expected_pretty.bytes().filter(|&b| b == b'\n').count();
        let expected_minified = String::from_utf8(
            format_json(
                minified.as_bytes(),
                &FormatOptions {
                    minify: true,
                    ..FormatOptions::default()
                },
            )
            .unwrap(),
        )
        .unwrap();
        let expected_minified_escaped = json_escape_str(&expected_minified);

        let mut stream = Vec::new();
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"minify":true}}}"#,
        ));
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///pretty.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            expected_pretty_escaped
        )));
        for req_id in [10, 11] {
            stream.extend_from_slice(&frame_str(&format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"file:///pretty.json"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#
            )));
        }
        stream.extend_from_slice(&frame_str(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///min_fix.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            json_escape_str(&minified_fix)
        )));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":12,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///min_fix.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"context":{"diagnostics":[]}}}"#,
        ));
        stream.extend_from_slice(&frame_str(
            r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
        ));
        stream.extend_from_slice(&frame_str(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(stream);
        let mut writer = Vec::new();
        let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(code, 0);

        let frames = collect_output_frames(&writer);
        // [0] init, [1] diag pretty, [2] fmt 10, [3] fmt 11, [4] diag min_fix, [5] codeAction 12, [6] shutdown
        assert_eq!(frames.len(), 7);
        for (idx, req_id) in [(2usize, 10usize), (3, 11)] {
            let expected = format!(
                r#"{{"jsonrpc":"2.0","id":{req_id},"result":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":{pretty_lines},"character":0}}}},"newText":"{expected_minified_escaped}"}}]}}"#
            );
            assert_eq!(frames[idx], expected);
        }
        let expected_fix = format!(
            r#"{{"jsonrpc":"2.0","id":12,"result":[{{"title":"Fix JSON syntax issues (tvek)","kind":"quickfix","isPreferred":true,"edit":{{"changes":{{"file:///min_fix.json":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":{}}}}},"newText":"{expected_minified_escaped}"}}]}}}}}}]}}"#,
            minified_fix.len()
        );
        assert_eq!(frames[5], expected_fix);
    }
}

#[test]
fn adversarial_third_party_notices_packaging_contract() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let notices_path = root.join("THIRD-PARTY-NOTICES.txt");
    assert!(
        notices_path.is_file(),
        "THIRD-PARTY-NOTICES.txt missing at CARGO_MANIFEST_DIR"
    );
    let notices = std::fs::read_to_string(&notices_path).unwrap();
    assert!(
        !notices.trim().is_empty(),
        "THIRD-PARTY-NOTICES.txt must be non-empty"
    );

    let cargo_toml = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let package_section = toml_section(&cargo_toml, "[package]");
    let include_start = package_section
        .find("include")
        .expect("Cargo.toml [package] missing include list");
    let include_tail = &package_section[include_start..];
    let array_open = include_tail
        .find('[')
        .expect("Cargo.toml [package].include must be an array");
    let array_close = include_tail[array_open..]
        .find(']')
        .expect("Cargo.toml [package].include array must terminate");
    let cargo_include_array = &include_tail[array_open..=array_open + array_close];
    assert!(
        cargo_include_array.contains(r#""/THIRD-PARTY-NOTICES.txt""#),
        "Cargo.toml [package].include missing \"/THIRD-PARTY-NOTICES.txt\": {cargo_include_array}"
    );

    let pyproject_toml = std::fs::read_to_string(root.join("pyproject.toml")).unwrap();
    let build_system_section = toml_section(&pyproject_toml, "[build-system]");
    let requires_line = build_system_section
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("requires") && l.contains('='))
        .expect("pyproject.toml [build-system] missing requires entry");
    assert!(
        requires_line.contains(r#""maturin>=1.9.3,<2.0""#),
        "pyproject.toml [build-system].requires must pin \"maturin>=1.9.3,<2.0\": {requires_line}"
    );

    let project_section = toml_section(&pyproject_toml, "[project]");
    assert!(
        project_section
            .lines()
            .any(|l| l.trim() == r#"license = "MIT OR Apache-2.0""#),
        "pyproject.toml [project] must declare PEP 639 SPDX license = \"MIT OR Apache-2.0\""
    );
    let license_files_line = project_section
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("license-files") && l.contains('='))
        .expect("pyproject.toml [project] missing license-files entry");
    let lf_open = license_files_line
        .find('[')
        .expect("license-files must be an array");
    let lf_close = license_files_line[lf_open..]
        .find(']')
        .expect("license-files array must terminate");
    let lf_array = &license_files_line[lf_open..=lf_open + lf_close];
    for required in [
        r#""LICENSE-APACHE""#,
        r#""LICENSE-MIT""#,
        r#""THIRD-PARTY-NOTICES.txt""#,
    ] {
        assert!(
            lf_array.contains(required),
            "pyproject.toml [project].license-files missing {required}: {lf_array}"
        );
    }
    assert!(
        !pyproject_toml.contains("License ::"),
        "pyproject.toml must not retain deprecated `License ::` classifiers alongside PEP 639 license"
    );

    let maturin_section = toml_section(&pyproject_toml, "[tool.maturin]");
    assert!(
        !maturin_section
            .lines()
            .map(str::trim)
            .any(|l| l.starts_with("include") && l.contains('='))
            && !maturin_section.contains("THIRD-PARTY-NOTICES.txt"),
        "pyproject.toml [tool.maturin] must not pack THIRD-PARTY-NOTICES.txt at wheel root: {maturin_section}"
    );

    let release_yml =
        std::fs::read_to_string(root.join(".github").join("workflows").join("release.yml"))
            .unwrap();
    let has_unix_stage = release_yml.lines().map(str::trim).any(|l| {
        l.starts_with("cp ")
            && l.contains(r#""$STAGE_DIR/""#)
            && [
                "README.md",
                "LICENSE-MIT",
                "LICENSE-APACHE",
                "THIRD-PARTY-NOTICES.txt",
            ]
            .iter()
            .all(|f| l.contains(f))
    });
    assert!(
        has_unix_stage,
        ".github/workflows/release.yml Unix .tar.gz staging `cp` must include README.md, LICENSE-MIT, LICENSE-APACHE, and THIRD-PARTY-NOTICES.txt"
    );
    let has_win_stage = release_yml.lines().map(str::trim).any(|l| {
        l.starts_with("Copy-Item ")
            && l.contains(r#""$stageDir/""#)
            && [
                "README.md",
                "LICENSE-MIT",
                "LICENSE-APACHE",
                "THIRD-PARTY-NOTICES.txt",
            ]
            .iter()
            .all(|f| l.contains(f))
    });
    assert!(
        has_win_stage,
        ".github/workflows/release.yml Windows .zip staging `Copy-Item` must include README.md, LICENSE-MIT, LICENSE-APACHE, and THIRD-PARTY-NOTICES.txt"
    );
}

fn assert_pinned_maturin_action_steps(workflow_name: &str, yml: &str, expected_count: usize) {
    let lines: Vec<&str> = yml.lines().collect();
    let mut found = 0usize;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with("uses:") || !trimmed.contains("PyO3/maturin-action@") {
            continue;
        }
        found += 1;
        let uses_indent = line.len() - line.trim_start().len();
        let mut with_indent: Option<usize> = None;
        let mut maturin_version: Option<&str> = None;

        for next in &lines[i + 1..] {
            let next_trimmed = next.trim();
            if next_trimmed.is_empty() || next_trimmed.starts_with('#') {
                continue;
            }
            let indent = next.len() - next.trim_start().len();
            if indent < uses_indent || (indent == uses_indent && next_trimmed.starts_with("- ")) {
                break;
            }
            if indent == uses_indent && next_trimmed == "with:" {
                with_indent = Some(indent);
                continue;
            }
            if indent == uses_indent {
                with_indent = None;
                continue;
            }
            if with_indent.is_some_and(|wi| indent > wi) {
                if let Some(val) = next_trimmed.strip_prefix("maturin-version:") {
                    assert!(
                        maturin_version.is_none(),
                        "{workflow_name}: duplicate maturin-version in PyO3/maturin-action step at line {}",
                        i + 1
                    );
                    maturin_version = Some(val.trim().trim_matches(|c| c == '"' || c == '\''));
                }
            }
        }

        let ver = maturin_version.unwrap_or_else(|| {
            panic!(
                "{workflow_name}: PyO3/maturin-action step at line {} missing maturin-version pin",
                i + 1
            )
        });
        assert_ne!(
            ver, "latest",
            "{workflow_name}: maturin-version must not float to latest"
        );
        assert!(
            !ver.contains("${{"),
            "{workflow_name}: maturin-version must be static, got {ver}"
        );
        let core = ver
            .strip_prefix("v1.")
            .unwrap_or_else(|| panic!("{workflow_name}: expected v1.<minor>.<patch>, got {ver}"));
        let parts: Vec<&str> = core.split('.').collect();
        assert_eq!(
            parts.len(),
            2,
            "{workflow_name}: expected v1.<minor>.<patch>, got {ver}"
        );
        let valid_num = |s: &str| {
            !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s.len() == 1 || !s.starts_with('0'))
        };
        assert!(
            valid_num(parts[0]) && valid_num(parts[1]),
            "{workflow_name}: non-canonical maturin-version {ver}"
        );
        let minor: u32 = parts[0].parse().unwrap();
        let patch: u32 = parts[1].parse().unwrap();
        assert!(
            (minor, patch) >= (9, 3),
            "{workflow_name}: maturin-version {ver} must be >= v1.9.3 for PEP 639 support"
        );
    }
    assert_eq!(
        found, expected_count,
        "{workflow_name}: expected {expected_count} PyO3/maturin-action steps, found {found}"
    );
}

#[test]
fn adversarial_ci_and_release_workflow_hardening_contract() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let workflows = root.join(".github").join("workflows");
    let ci_yml = std::fs::read_to_string(workflows.join("ci.yml")).unwrap();
    let release_yml = std::fs::read_to_string(workflows.join("release.yml")).unwrap();

    assert_pinned_maturin_action_steps("ci.yml", &ci_yml, 1);
    assert_pinned_maturin_action_steps("release.yml", &release_yml, 2);

    // Verify `publish-github-release` declares a static `environment:` block
    let lines: Vec<&str> = release_yml.lines().collect();
    let job_idx = lines
        .iter()
        .position(|l| l.trim_end() == "  publish-github-release:")
        .expect("release.yml missing publish-github-release job");
    let mut env_name: Option<&str> = None;
    let mut env_url: Option<&str> = None;
    let mut in_env = false;
    for line in &lines[job_idx + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent <= 2 {
            break;
        }
        if indent == 4 {
            in_env = trimmed == "environment:";
            continue;
        }
        if in_env && indent == 6 {
            if let Some(v) = trimmed.strip_prefix("name:") {
                env_name = Some(v.trim().trim_matches(|c| c == '"' || c == '\''));
            } else if let Some(v) = trimmed.strip_prefix("url:") {
                env_url = Some(v.trim().trim_matches(|c| c == '"' || c == '\''));
            }
        }
    }
    assert_eq!(
        env_name,
        Some("github-release"),
        "publish-github-release must declare environment.name: github-release"
    );
    let url = env_url.expect("publish-github-release must declare static environment.url");
    assert!(
        url.starts_with("https://") && !url.contains("${{"),
        "publish-github-release environment.url must be a static https URL, got {url}"
    );
}
