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
// 6. F-b36f8b39 High-Escape (2 MiB, 4 MiB] Boundary & v0.1.6 Version Lockstep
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

#[test]
fn adversarial_version_lockstep_0_1_6() {
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.1.6");

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let pyproject_toml = std::fs::read_to_string(root.join("pyproject.toml")).unwrap();
    let readme_md = std::fs::read_to_string(root.join("README.md")).unwrap();

    assert!(
        cargo_toml
            .lines()
            .any(|l| l.trim() == r#"version = "0.1.6""#),
        "Cargo.toml missing exact version = \"0.1.6\""
    );
    assert!(
        pyproject_toml
            .lines()
            .any(|l| l.trim() == r#"version = "0.1.6""#),
        "pyproject.toml missing exact version = \"0.1.6\""
    );
    assert!(
        readme_md.contains("tvek 0.1.6"),
        "README.md missing `tvek 0.1.6` --version documentation"
    );

    // Also verify LSP `initialize` reports `serverInfo.version == "0.1.6"`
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
    assert!(
        frames[0].contains(r#""serverInfo":{"name":"tvek","version":"0.1.6"}"#),
        "unexpected initialize serverInfo: {}",
        frames[0]
    );
}
