use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Read, Write};

use crate::error::sanitize_for_terminal;
use crate::lexer::{
    format_json_into_buf, is_ident_continue, lint_json_multi_with_options,
    skip_plain_ascii_string_bytes, skip_rfc8259_whitespace, FormatOptions, DEFAULT_LINE_WIDTH,
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, MAX_LINE_WIDTH, MAX_LINT_DIAGNOSTICS,
};

const MAX_HEADER_LINE_BYTES: usize = 4096;
const MAX_HEADERS: usize = 32;
const MAX_OPEN_DOCUMENTS: usize = 1024;
const MAX_URI_BYTES: usize = 4096;
const MAX_TOTAL_DOCUMENT_BYTES: usize = 256 * 1024 * 1024; // 256 MiB aggregate cap across open docs
const MAX_FRAME_PREALLOC_BYTES: usize = 64 * 1024; // 64 KiB cap on initial frame buffer reservation
const MAX_EDIT_SLACK_BYTES: usize = 64 * 1024; // 64 KiB cap on per-document edit slack
const MAX_RETAINED_SCRATCH_CAPACITY: usize = 4 * 1024 * 1024; // 4 MiB RSS cap per pooled scratch buffer
const SCRATCH_SHRINK_TARGET_CAPACITY: usize = 256 * 1024; // 256 KiB target after shrinking oversized scratch buffer
const MAX_URI_SPARE_CAPACITY: usize = 64; // Max uncharged spare capacity retained on stored URI keys
const MAX_RPC_DEPTH: usize = 32;
const MAX_RPC_NODES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspConfig {
    pub sort_keys: bool,
    pub minify: bool,
    pub allow_comments: bool,
    pub line_width: usize,
    pub max_input_bytes: usize,
}

impl Default for LspConfig {
    fn default() -> Self {
        Self {
            sort_keys: false,
            minify: false,
            allow_comments: true,
            line_width: DEFAULT_LINE_WIDTH,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }
}

/// Runs the LSP server over standard input and standard output.
/// Returns the process exit code (`0` on clean shutdown+exit, `1` on uninitialized exit, `2` on I/O error).
pub fn run_stdio_server(config: LspConfig) -> u8 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());

    match run_server_loop(&mut reader, &mut writer, config) {
        Ok(code) => code,
        Err(e) => {
            let stderr = io::stderr();
            let mut err_lock = stderr.lock();
            let _ = writeln!(
                err_lock,
                "error: LSP server I/O error: {}",
                sanitize_for_terminal(&e.to_string(), false)
            );
            2
        }
    }
}

struct OpenDocument {
    text: String,
    had_diagnostics: bool,
}

struct LspScratch {
    frame_buf: Vec<u8>,
    fmt_buf: Vec<u8>,
    resp_buf: Vec<u8>,
    header_line_buf: Vec<u8>,
}

impl LspScratch {
    fn new() -> Self {
        Self {
            frame_buf: Vec::new(),
            fmt_buf: Vec::new(),
            resp_buf: Vec::new(),
            header_line_buf: Vec::with_capacity(128),
        }
    }

    #[inline]
    fn reset_after_turn(&mut self) {
        shrink_pooled_buf(&mut self.frame_buf);
        shrink_pooled_buf(&mut self.fmt_buf);
        shrink_pooled_buf(&mut self.resp_buf);
        self.header_line_buf.clear();
        if self.header_line_buf.capacity() > MAX_HEADER_LINE_BYTES * 2 {
            self.header_line_buf.shrink_to(128);
        }
    }
}

#[inline]
fn shrink_pooled_buf(buf: &mut Vec<u8>) {
    buf.clear();
    if buf.capacity() > MAX_RETAINED_SCRATCH_CAPACITY {
        buf.shrink_to(SCRATCH_SHRINK_TARGET_CAPACITY);
    }
}

struct ServerState {
    documents: HashMap<String, OpenDocument>,
    total_open_bytes: usize,
    rejected_dirty_uris: HashSet<String>,
    rejected_dirty_uris_overflowed: bool,
    initialized: bool,
    shutdown_requested: bool,
}

impl ServerState {
    fn new() -> Self {
        Self {
            documents: HashMap::new(),
            total_open_bytes: 0,
            rejected_dirty_uris: HashSet::new(),
            rejected_dirty_uris_overflowed: false,
            initialized: false,
            shutdown_requested: false,
        }
    }

    fn evict_document(&mut self, uri: &str) -> Option<OpenDocument> {
        if let Some(old_doc) = self.documents.remove(uri) {
            let removed_cost = uri.len().saturating_add(old_doc.text.len());
            self.total_open_bytes = self.total_open_bytes.saturating_sub(removed_cost);
            Some(old_doc)
        } else {
            None
        }
    }

    fn mark_rejected_uri_dirty(&mut self, mut uri: String) {
        if uri.len() > MAX_URI_BYTES {
            return;
        }
        if self.rejected_dirty_uris.contains(uri.as_str()) {
            return;
        }
        if self.rejected_dirty_uris.len() >= MAX_OPEN_DOCUMENTS {
            if let Some(evicted) = self.rejected_dirty_uris.iter().next().cloned() {
                self.rejected_dirty_uris.remove(&evicted);
                self.rejected_dirty_uris_overflowed = true;
            }
        }
        tighten_uri_capacity(&mut uri);
        self.rejected_dirty_uris.insert(uri);
    }

    fn publish_diagnostics_slice<W: Write>(
        &mut self,
        writer: &mut W,
        uri: &str,
        diags: &[(usize, usize, usize, String)],
        resp_buf: &mut Vec<u8>,
    ) -> io::Result<bool> {
        let has_diags = !diags.is_empty();
        write_publish_diagnostics_notification(uri, diags, resp_buf);
        write_lsp_frame_bytes(writer, resp_buf)?;

        if let Some(doc) = self.documents.get_mut(uri) {
            doc.had_diagnostics = has_diags;
            self.rejected_dirty_uris.remove(uri);
        } else if has_diags {
            self.mark_rejected_uri_dirty(uri.to_owned());
        } else {
            self.rejected_dirty_uris.remove(uri);
        }
        Ok(has_diags)
    }

    fn publish_rejected_doc_diagnostic<W: Write>(
        &mut self,
        writer: &mut W,
        uri: String,
        resp_buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        let diag = [(
            0,
            0,
            0,
            "Document exceeds maximum allowed size or open document capacity".to_string(),
        )];
        write_publish_diagnostics_notification(&uri, &diag, resp_buf);
        write_lsp_frame_bytes(writer, resp_buf)?;
        self.mark_rejected_uri_dirty(uri);
        Ok(())
    }
}

#[inline]
fn tighten_uri_capacity(uri: &mut String) {
    if uri.capacity() > uri.len().saturating_add(MAX_URI_SPARE_CAPACITY) {
        uri.shrink_to_fit();
    }
}

#[inline]
fn compute_edit_slack(text_len: usize, max_input_bytes: usize, aggregate_headroom: usize) -> usize {
    (text_len / 16)
        .min(MAX_EDIT_SLACK_BYTES)
        .min(max_input_bytes.saturating_sub(text_len))
        .min(aggregate_headroom)
}

#[inline]
fn ensure_initial_edit_slack(text: &mut String, max_input_bytes: usize, aggregate_headroom: usize) {
    let slack = compute_edit_slack(text.len(), max_input_bytes, aggregate_headroom);
    let max_excess = slack.saturating_mul(2).max(256).min(aggregate_headroom);
    let spare = text.capacity().saturating_sub(text.len());
    if spare > max_excess {
        text.shrink_to(text.len().saturating_add(slack));
    } else if slack > 0 && spare < slack {
        text.reserve_exact(slack);
    }
}

#[inline]
fn replenish_edit_slack_if_low(
    text: &mut String,
    max_input_bytes: usize,
    aggregate_headroom: usize,
) {
    let slack = compute_edit_slack(text.len(), max_input_bytes, aggregate_headroom);
    let max_excess = slack.saturating_mul(2).max(256).min(aggregate_headroom);
    let spare = text.capacity().saturating_sub(text.len());
    if spare > max_excess {
        text.shrink_to(text.len().saturating_add(slack));
    } else if slack > 0 && spare <= slack / 4 {
        text.reserve_exact(slack);
    }
}

#[inline]
fn prepare_pooled_resp_buf(resp_buf: &mut Vec<u8>, needed: usize) {
    resp_buf.clear();
    if needed > MAX_RETAINED_SCRATCH_CAPACITY / 2 && needed <= MAX_RETAINED_SCRATCH_CAPACITY {
        if resp_buf.capacity() < MAX_RETAINED_SCRATCH_CAPACITY {
            resp_buf.reserve_exact(MAX_RETAINED_SCRATCH_CAPACITY);
        }
        return;
    }
    if resp_buf.capacity() >= needed {
        return;
    }
    resp_buf.reserve(needed);
}

#[inline]
fn prepare_pooled_fmt_buf(buf: &mut Vec<u8>, len: usize, minify: bool, max_out: usize) {
    buf.clear();
    if minify {
        return;
    }
    let est = len.saturating_add(len / 4).saturating_add(16).min(max_out);
    let cap = MAX_RETAINED_SCRATCH_CAPACITY.min(max_out);
    if est > MAX_RETAINED_SCRATCH_CAPACITY / 2 && est <= cap && buf.capacity() < cap {
        buf.reserve_exact(cap);
    }
}

/// Core LSP message loop parameterized over `BufRead` and `Write` for deterministic unit testing.
pub fn run_server_loop<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: LspConfig,
) -> io::Result<u8> {
    let mut state = ServerState::new();
    let mut scratch = LspScratch::new();
    run_server_loop_with_state(reader, writer, config, &mut state, &mut scratch)
}

fn run_server_loop_with_state<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut config: LspConfig,
    state: &mut ServerState,
    scratch: &mut LspScratch,
) -> io::Result<u8> {
    let host_max_input_bytes = config.max_input_bytes.min(DEFAULT_MAX_INPUT_BYTES);
    config.max_input_bytes = host_max_input_bytes;

    loop {
        let has_frame = read_lsp_frame_into(
            reader,
            max_frame_size(config.max_input_bytes),
            &mut scratch.frame_buf,
            &mut scratch.header_line_buf,
        )?;
        if !has_frame {
            break;
        }

        let turn_res = process_lsp_turn(writer, &mut config, host_max_input_bytes, state, scratch);
        scratch.reset_after_turn();
        if let Some(exit_code) = turn_res? {
            return Ok(exit_code);
        }
    }

    Ok(if state.shutdown_requested { 0 } else { 1 })
}

fn write_empty_array_result<W: Write>(
    writer: &mut W,
    id_str: &str,
    resp_buf: &mut Vec<u8>,
) -> io::Result<()> {
    resp_buf.clear();
    resp_buf.reserve(id_str.len() + 32);
    resp_buf.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    resp_buf.extend_from_slice(id_str.as_bytes());
    resp_buf.extend_from_slice(br#","result":[]}"#);
    write_lsp_frame_bytes(writer, resp_buf)
}

fn process_lsp_turn<W: Write>(
    writer: &mut W,
    config: &mut LspConfig,
    host_max_input_bytes: usize,
    state: &mut ServerState,
    scratch: &mut LspScratch,
) -> io::Result<Option<u8>> {
    let parsed_msg = parse_rpc_value(&scratch.frame_buf);
    shrink_pooled_buf(&mut scratch.frame_buf);
    let Some(mut msg) = parsed_msg else {
        let err_resp =
            br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#;
        write_lsp_frame_bytes(writer, err_resp)?;
        return Ok(None);
    };

    let id_raw = msg.get_field("id").map(serialize_rpc_value);
    let method = msg.take_field_str("method");
    let mut params = msg.remove_field("params");

    let Some(method_name) = method else {
        if let Some(id_str) = id_raw {
            let resp = format!(
                r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32600,"message":"Invalid Request"}}}}"#,
                id_str
            );
            write_lsp_frame_bytes(writer, resp.as_bytes())?;
        }
        return Ok(None);
    };

    if method_name == "exit" {
        return Ok(Some(if state.shutdown_requested { 0 } else { 1 }));
    }

    if state.shutdown_requested {
        if let Some(id_str) = id_raw {
            let resp = format!(
                r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32600,"message":"Server is shutting down"}}}}"#,
                id_str
            );
            write_lsp_frame_bytes(writer, resp.as_bytes())?;
        }
        return Ok(None);
    }

    // TVEK-13: Enforce LSP 3.17 initialization lifecycle before processing requests or notifications
    if !state.initialized && method_name != "initialize" {
        if let Some(id_str) = id_raw {
            let resp = format!(
                r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32002,"message":"Server not initialized"}}}}"#,
                id_str
            );
            write_lsp_frame_bytes(writer, resp.as_bytes())?;
        }
        return Ok(None);
    }

    match method_name.as_str() {
        "initialize" => {
            if state.initialized {
                if let Some(id_str) = id_raw {
                    let resp = format!(
                        r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32600,"message":"Server is already initialized"}}}}"#,
                        id_str
                    );
                    write_lsp_frame_bytes(writer, resp.as_bytes())?;
                }
                return Ok(None);
            }
            state.initialized = true;
            if let Some(init_opts) = params
                .as_ref()
                .and_then(|p| p.get_field("initializationOptions"))
            {
                apply_initialization_options(config, init_opts, host_max_input_bytes);
            }
            if let Some(id_str) = id_raw {
                let resp = format!(
                    concat!(
                        r#"{{"jsonrpc":"2.0","id":{},"result":{{"#,
                        r#""capabilities":{{"textDocumentSync":{{"openClose":true,"change":2}},"documentFormattingProvider":true,"codeActionProvider":{{"codeActionKinds":["quickfix","source.fixAll","source.fixAll.tvek"]}}}},"#,
                        r#""serverInfo":{{"name":"tvek","version":""#,
                        env!("CARGO_PKG_VERSION"),
                        r#""}}"#,
                        r#"}}}}"#
                    ),
                    id_str
                );
                write_lsp_frame_bytes(writer, resp.as_bytes())?;
            }
        }
        "initialized" | "$/cancelRequest" | "$/setTrace" => {
            // Standard notifications requiring no response
        }
        "shutdown" => {
            state.shutdown_requested = true;
            if let Some(id_str) = id_raw {
                let resp = format!(r#"{{"jsonrpc":"2.0","id":{},"result":null}}"#, id_str);
                write_lsp_frame_bytes(writer, resp.as_bytes())?;
            }
        }
        "textDocument/didOpen" => {
            if let Some(mut td) = params.as_mut().and_then(|p| p.remove_field("textDocument")) {
                if let (Some(uri), Some(text)) =
                    (td.take_field_str("uri"), td.take_field_str("text"))
                {
                    handle_document_update(
                        writer,
                        state,
                        uri,
                        text,
                        config,
                        &mut scratch.resp_buf,
                    )?;
                }
            }
        }
        "textDocument/didChange" => {
            if let Some(mut p) = params {
                let uri_opt = p
                    .remove_field("textDocument")
                    .and_then(|mut td| td.take_field_str("uri"));
                let changes_opt = p
                    .remove_field("contentChanges")
                    .and_then(RpcValue::into_array);

                if let (Some(uri), Some(changes)) = (uri_opt, changes_opt) {
                    handle_document_changes(
                        writer,
                        state,
                        uri,
                        changes,
                        config,
                        &mut scratch.resp_buf,
                    )?;
                }
            }
        }
        "textDocument/didClose" => {
            if let Some(uri) = params
                .as_ref()
                .and_then(|p| p.get_field("textDocument"))
                .and_then(|td| td.get_field("uri"))
                .and_then(|v| v.as_str())
            {
                if uri.len() <= MAX_URI_BYTES {
                    let evicted = state.evict_document(uri);
                    let was_rejected_dirty = state.rejected_dirty_uris.remove(uri);
                    let should_clear = match evicted {
                        Some(doc) => doc.had_diagnostics || was_rejected_dirty,
                        None => was_rejected_dirty || state.rejected_dirty_uris_overflowed,
                    };
                    if should_clear {
                        state.publish_diagnostics_slice(writer, uri, &[], &mut scratch.resp_buf)?;
                    }
                }
            }
        }
        "textDocument/formatting" => {
            let Some(id_str) = id_raw else {
                return Ok(None);
            };
            let uri_opt = params
                .as_ref()
                .and_then(|p| p.get_field("textDocument"))
                .and_then(|td| td.get_field("uri"))
                .and_then(|v| v.as_str());

            let Some(uri) = uri_opt else {
                write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                return Ok(None);
            };

            let Some(doc) = state.documents.get(uri) else {
                write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                return Ok(None);
            };
            let doc_text = &doc.text;

            let (tab_size, insert_spaces) = extract_formatting_options(params.as_ref());
            let indent = if insert_spaces {
                tab_size.clamp(1, 64)
            } else {
                0
            };
            let fmt_opts = FormatOptions {
                minify: config.minify,
                indent,
                sort_keys: config.sort_keys,
                allow_comments: config.allow_comments,
                line_width: config.line_width,
                fix: false,
            };

            let max_out = compute_lsp_max_output_bytes(config.max_input_bytes);
            prepare_pooled_fmt_buf(
                &mut scratch.fmt_buf,
                doc_text.len(),
                fmt_opts.minify,
                max_out,
            );
            match format_json_into_buf(
                doc_text.as_bytes(),
                &fmt_opts,
                max_out,
                &mut scratch.fmt_buf,
            ) {
                Ok(()) => {
                    if scratch.fmt_buf.as_slice() == doc_text.as_bytes() {
                        write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                    } else {
                        let (end_line, end_char) = end_position_utf16(doc_text);
                        let needed = scratch
                            .fmt_buf
                            .len()
                            .saturating_add(scratch.fmt_buf.len() / 4)
                            .saturating_add(id_str.len())
                            .saturating_add(512);
                        prepare_pooled_resp_buf(&mut scratch.resp_buf, needed);
                        scratch
                            .resp_buf
                            .extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
                        scratch.resp_buf.extend_from_slice(id_str.as_bytes());
                        scratch.resp_buf.extend_from_slice(
                            br#","result":[{"range":{"start":{"line":0,"character":0},"end":{"line":"#,
                        );
                        push_usize_ascii(&mut scratch.resp_buf, end_line);
                        scratch.resp_buf.extend_from_slice(br#","character":"#);
                        push_usize_ascii(&mut scratch.resp_buf, end_char);
                        scratch.resp_buf.extend_from_slice(br#"}},"newText":""#);
                        escape_json_bytes(&scratch.fmt_buf, &mut scratch.resp_buf);
                        scratch.resp_buf.extend_from_slice(br#""}]}"#);
                        write_lsp_frame_bytes(writer, &scratch.resp_buf)?;
                    }
                }
                Err(_) => {
                    write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                }
            }
        }
        "textDocument/codeAction" => {
            let Some(id_str) = id_raw else {
                return Ok(None);
            };
            let uri_opt = params
                .as_ref()
                .and_then(|p| p.get_field("textDocument"))
                .and_then(|td| td.get_field("uri"))
                .and_then(|v| v.as_str());

            let Some(uri) = uri_opt else {
                write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                return Ok(None);
            };

            let Some(doc) = state.documents.get(uri) else {
                write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                return Ok(None);
            };

            // TVEK-22: O(1) cached diagnostic check avoids re-linting valid documents on every cursor move
            if !doc.had_diagnostics {
                write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                return Ok(None);
            }

            // TVEK-22: Respect params.context.only and emit a single matching CodeAction
            let Some((action_title, action_kind, is_preferred)) =
                select_code_action_kind(params.as_ref())
            else {
                write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                return Ok(None);
            };

            let max_out = compute_lsp_max_output_bytes(config.max_input_bytes);
            let fix_opts = FormatOptions {
                minify: config.minify,
                indent: 2,
                sort_keys: config.sort_keys,
                allow_comments: config.allow_comments,
                line_width: config.line_width,
                fix: true,
            };

            prepare_pooled_fmt_buf(
                &mut scratch.fmt_buf,
                doc.text.len(),
                fix_opts.minify,
                max_out,
            );
            match format_json_into_buf(
                doc.text.as_bytes(),
                &fix_opts,
                max_out,
                &mut scratch.fmt_buf,
            ) {
                Ok(()) => {
                    let (end_line, end_char) = end_position_utf16(&doc.text);
                    // TVEK-22 / Lever 2: Stream escaped URI and formatted bytes directly into pooled `resp_buf`
                    let needed = scratch
                        .fmt_buf
                        .len()
                        .saturating_add(scratch.fmt_buf.len() / 4)
                        .saturating_add(uri.len())
                        .saturating_add(id_str.len())
                        .saturating_add(512);
                    prepare_pooled_resp_buf(&mut scratch.resp_buf, needed);
                    scratch
                        .resp_buf
                        .extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
                    scratch.resp_buf.extend_from_slice(id_str.as_bytes());
                    scratch
                        .resp_buf
                        .extend_from_slice(br#","result":[{"title":""#);
                    scratch.resp_buf.extend_from_slice(action_title.as_bytes());
                    scratch.resp_buf.extend_from_slice(br#"","kind":""#);
                    scratch.resp_buf.extend_from_slice(action_kind.as_bytes());
                    if is_preferred {
                        scratch
                            .resp_buf
                            .extend_from_slice(br#"","isPreferred":true,"edit":{"changes":{""#);
                    } else {
                        scratch
                            .resp_buf
                            .extend_from_slice(br#"","edit":{"changes":{""#);
                    }
                    escape_json_bytes(uri.as_bytes(), &mut scratch.resp_buf);
                    scratch.resp_buf.extend_from_slice(
                        br#"":[{"range":{"start":{"line":0,"character":0},"end":{"line":"#,
                    );
                    push_usize_ascii(&mut scratch.resp_buf, end_line);
                    scratch.resp_buf.extend_from_slice(br#","character":"#);
                    push_usize_ascii(&mut scratch.resp_buf, end_char);
                    scratch.resp_buf.extend_from_slice(br#"}},"newText":""#);
                    escape_json_bytes(&scratch.fmt_buf, &mut scratch.resp_buf);
                    scratch.resp_buf.extend_from_slice(br#""}]}}}]}"#);
                    write_lsp_frame_bytes(writer, &scratch.resp_buf)?;
                }
                Err(_) => {
                    write_empty_array_result(writer, &id_str, &mut scratch.resp_buf)?;
                }
            }
        }
        _ => {
            if let Some(id_str) = id_raw {
                let resp = format!(
                    r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32601,"message":"Method not found"}}}}"#,
                    id_str
                );
                write_lsp_frame_bytes(writer, resp.as_bytes())?;
            }
        }
    }

    Ok(None)
}

/// Inserts or updates a document in the bounded store, taking ownership of `uri` and `text`
/// so no full-document clone occurs on `didOpen`. If any resource limit is exceeded
/// (`MAX_URI_BYTES`, `config.max_input_bytes`, `MAX_OPEN_DOCUMENTS`, or aggregate memory cap),
/// evicts any stale cached entry for `uri` so subsequent `textDocument/formatting` requests
/// never format stale text (TVEK-10 / TVEK-11).
fn handle_document_update<W: Write>(
    writer: &mut W,
    state: &mut ServerState,
    mut uri: String,
    mut text: String,
    config: &LspConfig,
    resp_buf: &mut Vec<u8>,
) -> io::Result<()> {
    if uri.len() > MAX_URI_BYTES {
        return Ok(());
    }

    // Evict any prior version first so `total_open_bytes` reflects remaining documents
    // and stale text is never retained if the new update is rejected (TVEK-11).
    let _ = state.evict_document(&uri);

    let max_aggregate = config
        .max_input_bytes
        .saturating_mul(2)
        .min(MAX_TOTAL_DOCUMENT_BYTES)
        .max(config.max_input_bytes);
    let entry_cost = uri.len().saturating_add(text.len());

    if text.len() > config.max_input_bytes
        || state.documents.len() >= MAX_OPEN_DOCUMENTS
        || state.total_open_bytes.saturating_add(entry_cost) > max_aggregate
    {
        return state.publish_rejected_doc_diagnostic(writer, uri, resp_buf);
    }

    let had_diagnostics = publish_diagnostics_for_doc(writer, &uri, &text, config, resp_buf)?;
    state.rejected_dirty_uris.remove(uri.as_str());
    let new_total = state.total_open_bytes.saturating_add(entry_cost);
    state.total_open_bytes = new_total;
    ensure_initial_edit_slack(
        &mut text,
        config.max_input_bytes,
        max_aggregate.saturating_sub(new_total),
    );
    tighten_uri_capacity(&mut uri);
    state.documents.insert(
        uri,
        OpenDocument {
            text,
            had_diagnostics,
        },
    );
    Ok(())
}

/// Applies a sequence of full or incremental (`textDocumentSync: 2`) content changes to `uri` in-place
/// while enforcing `config.max_input_bytes`, `MAX_OPEN_DOCUMENTS`, and `MAX_TOTAL_DOCUMENT_BYTES`
/// (PERF-03 / TVEK-10 / TVEK-11 / TVEK-19).
fn handle_document_changes<W: Write>(
    writer: &mut W,
    state: &mut ServerState,
    mut uri: String,
    changes: Vec<RpcValue>,
    config: &LspConfig,
    resp_buf: &mut Vec<u8>,
) -> io::Result<()> {
    if uri.len() > MAX_URI_BYTES || changes.is_empty() {
        return Ok(());
    }

    // Remove the document from `documents` first so `total_open_bytes` reflects other open documents
    // and any rejected change leaves the stale document evicted (TVEK-11 / TVEK-19).
    let old_doc = state.evict_document(&uri);
    let old_had_diags = old_doc.as_ref().is_some_and(|d| d.had_diagnostics);
    let mut doc_opt = old_doc.map(|d| d.text);
    let mut had_full_sync = false;

    for mut change in changes {
        let Some(new_text) = change.take_field_str("text") else {
            if old_had_diags {
                state.mark_rejected_uri_dirty(uri);
            }
            return Ok(());
        };
        let range = change.get_field("range");
        match range {
            None => {
                if new_text.len() > config.max_input_bytes {
                    return state.publish_rejected_doc_diagnostic(writer, uri, resp_buf);
                }
                doc_opt = Some(new_text);
                had_full_sync = true;
            }
            Some(range_val) => {
                let Some(existing) = doc_opt.as_mut() else {
                    // Reject relative range edits when the document was never opened or was evicted (TVEK-19).
                    return Ok(());
                };
                if !apply_incremental_change(
                    existing,
                    Some(range_val),
                    &new_text,
                    config.max_input_bytes,
                ) {
                    return state.publish_rejected_doc_diagnostic(writer, uri, resp_buf);
                }
            }
        }
    }

    let Some(mut doc) = doc_opt else {
        return Ok(());
    };

    let max_aggregate = config
        .max_input_bytes
        .saturating_mul(2)
        .min(MAX_TOTAL_DOCUMENT_BYTES)
        .max(config.max_input_bytes);
    let entry_cost = uri.len().saturating_add(doc.len());

    if doc.len() > config.max_input_bytes
        || state.documents.len() >= MAX_OPEN_DOCUMENTS
        || state.total_open_bytes.saturating_add(entry_cost) > max_aggregate
    {
        return state.publish_rejected_doc_diagnostic(writer, uri, resp_buf);
    }

    let had_diagnostics = publish_diagnostics_for_doc(writer, &uri, &doc, config, resp_buf)?;
    state.rejected_dirty_uris.remove(uri.as_str());
    let new_total = state.total_open_bytes.saturating_add(entry_cost);
    state.total_open_bytes = new_total;
    let agg_headroom = max_aggregate.saturating_sub(new_total);
    if had_full_sync {
        ensure_initial_edit_slack(&mut doc, config.max_input_bytes, agg_headroom);
    } else {
        replenish_edit_slack_if_low(&mut doc, config.max_input_bytes, agg_headroom);
    }
    tighten_uri_capacity(&mut uri);
    state.documents.insert(
        uri,
        OpenDocument {
            text: doc,
            had_diagnostics,
        },
    );
    Ok(())
}

/// Applies either a full-document replacement (`range == None`) or an LSP incremental UTF-16 range
/// edit (`range == Some(...)`) to `doc`, enforcing `max_input_bytes` before mutating (PERF-03).
pub fn apply_incremental_change(
    doc: &mut String,
    range: Option<&RpcValue>,
    new_text: &str,
    max_input_bytes: usize,
) -> bool {
    match range {
        None => {
            if new_text.len() > max_input_bytes {
                return false;
            }
            doc.clear();
            doc.push_str(new_text);
            true
        }
        Some(range_obj) => {
            let Some(start_obj) = range_obj.get_field("start") else {
                return false;
            };
            let Some(end_obj) = range_obj.get_field("end") else {
                return false;
            };
            let (Some(start_line), Some(start_char), Some(end_line), Some(end_char)) = (
                start_obj.get_field("line").and_then(|v| v.as_usize()),
                start_obj.get_field("character").and_then(|v| v.as_usize()),
                end_obj.get_field("line").and_then(|v| v.as_usize()),
                end_obj.get_field("character").and_then(|v| v.as_usize()),
            ) else {
                return false;
            };

            if end_line < start_line || (end_line == start_line && end_char < start_char) {
                return false;
            }

            let Some((start_byte, start_line_start)) =
                utf16_position_to_byte_offset_from(doc, 0, 0, start_line, start_char)
            else {
                return false;
            };
            let end_byte = if start_line == end_line && start_char == end_char {
                start_byte
            } else {
                let Some((resolved_end, _)) = utf16_position_to_byte_offset_from(
                    doc,
                    start_line_start,
                    start_line,
                    end_line,
                    end_char,
                ) else {
                    return false;
                };
                resolved_end
            };
            if start_byte > end_byte || end_byte > doc.len() {
                return false;
            }

            let removed_len = end_byte - start_byte;
            let new_len = doc
                .len()
                .saturating_sub(removed_len)
                .saturating_add(new_text.len());
            if new_len > max_input_bytes {
                return false;
            }

            doc.replace_range(start_byte..end_byte, new_text);
            true
        }
    }
}

fn max_frame_size(max_input_bytes: usize) -> usize {
    // Allow JSON-RPC envelope + escaped document overhead up to 2x max_input_bytes + 64 KiB,
    // capped at DEFAULT_MAX_OUTPUT_BYTES (256 MiB).
    max_input_bytes
        .saturating_mul(2)
        .saturating_add(64 * 1024)
        .min(DEFAULT_MAX_OUTPUT_BYTES)
}

fn compute_lsp_max_output_bytes(max_input_bytes: usize) -> usize {
    if max_input_bytes == DEFAULT_MAX_INPUT_BYTES {
        DEFAULT_MAX_OUTPUT_BYTES
    } else {
        max_input_bytes
            .saturating_mul(4)
            .clamp(64 * 1024, DEFAULT_MAX_OUTPUT_BYTES)
    }
}

/// Applies client `initializationOptions` while clamping `maxSize` so a client can never
/// raise `max_input_bytes` above the host/CLI ceiling (TVEK-10).
fn apply_initialization_options(
    config: &mut LspConfig,
    init_opts: &RpcValue,
    host_max_input_bytes: usize,
) {
    if let Some(sort_keys) = init_opts
        .get_field("sortKeys")
        .or_else(|| init_opts.get_field("sort_keys"))
        .and_then(|v| v.as_bool())
    {
        config.sort_keys = sort_keys;
    }
    if let Some(minify) = init_opts.get_field("minify").and_then(|v| v.as_bool()) {
        config.minify = minify;
    }
    if let Some(allow_comments) = init_opts
        .get_field("allowComments")
        .or_else(|| init_opts.get_field("allow_comments"))
        .and_then(|v| v.as_bool())
    {
        config.allow_comments = allow_comments;
    }
    if let Some(strict) = init_opts.get_field("strict").and_then(|v| v.as_bool()) {
        config.allow_comments = !strict;
    }
    if let Some(structural) = init_opts.get_field("structural").and_then(|v| v.as_bool()) {
        if structural {
            config.line_width = 0;
        } else if config.line_width == 0 {
            config.line_width = DEFAULT_LINE_WIDTH;
        }
    }
    if let Some(line_width) = init_opts
        .get_field("lineWidth")
        .or_else(|| init_opts.get_field("line_width"))
        .and_then(|v| v.as_usize())
    {
        config.line_width = line_width.min(MAX_LINE_WIDTH);
    }
    if let Some(max_size) = init_opts
        .get_field("maxSize")
        .or_else(|| init_opts.get_field("max_size"))
        .and_then(|v| v.as_usize())
    {
        if max_size > 0 {
            config.max_input_bytes = max_size
                .min(host_max_input_bytes)
                .min(DEFAULT_MAX_INPUT_BYTES);
        }
    }
}

fn extract_formatting_options(params: Option<&RpcValue>) -> (usize, bool) {
    let mut tab_size = 2usize;
    let mut insert_spaces = true;

    if let Some(opts) = params.and_then(|p| p.get_field("options")) {
        if let Some(ts) = opts.get_field("tabSize").and_then(|v| v.as_usize()) {
            if ts > 0 {
                tab_size = ts.min(64);
            }
        }
        if let Some(ins) = opts.get_field("insertSpaces").and_then(|v| v.as_bool()) {
            insert_spaces = ins;
        }
    }

    (tab_size, insert_spaces)
}

fn select_code_action_kind(
    params: Option<&RpcValue>,
) -> Option<(&'static str, &'static str, bool)> {
    let only_arr = params
        .and_then(|p| p.get_field("context"))
        .and_then(|c| c.get_field("only"))
        .and_then(|o| o.as_array());

    let Some(arr) = only_arr else {
        return Some(("Fix JSON syntax issues (tvek)", "quickfix", true));
    };
    if arr.is_empty() {
        return Some(("Fix JSON syntax issues (tvek)", "quickfix", true));
    }

    let mut wants_quickfix = false;
    let mut wants_fix_all = false;
    for item in arr {
        if let Some(kind) = item.as_str() {
            if kind == "quickfix" || kind.starts_with("quickfix.") {
                wants_quickfix = true;
            } else if kind == "source" || kind == "source.fixAll" || kind == "source.fixAll.tvek" {
                wants_fix_all = true;
            }
        }
    }

    if wants_quickfix {
        Some(("Fix JSON syntax issues (tvek)", "quickfix", true))
    } else if wants_fix_all {
        Some((
            "Fix all auto-fixable tvek issues",
            "source.fixAll.tvek",
            false,
        ))
    } else {
        None
    }
}

fn publish_diagnostics_for_doc<W: Write>(
    writer: &mut W,
    uri: &str,
    text: &str,
    config: &LspConfig,
    resp_buf: &mut Vec<u8>,
) -> io::Result<bool> {
    let max_mem = compute_lsp_max_output_bytes(config.max_input_bytes);
    let errs = lint_json_multi_with_options(
        text.as_bytes(),
        config.allow_comments,
        max_mem,
        MAX_LINT_DIAGNOSTICS,
    );
    let had_diagnostics = !errs.is_empty();
    let mut diags: Vec<(usize, usize, usize, String)> = Vec::with_capacity(errs.len());
    let mut pos_cursor = Utf16PositionCursor::new(text);
    for err in errs {
        let (line_0, char_0) = pos_cursor.position_at(err.offset);
        let mut safe_off = err.offset.min(text.len());
        while safe_off > 0 && !text.is_char_boundary(safe_off) {
            safe_off -= 1;
        }
        let char_end = if safe_off < text.len() {
            let ch_len = text[safe_off..]
                .chars()
                .next()
                .map(|c| {
                    if c == '\n' || c == '\r' {
                        0
                    } else {
                        c.len_utf16()
                    }
                })
                .unwrap_or(0);
            char_0 + ch_len
        } else {
            char_0
        };
        diags.push((line_0, char_0, char_end, err.message));
    }

    write_publish_diagnostics_notification(uri, &diags, resp_buf);
    write_lsp_frame_bytes(writer, resp_buf)?;
    Ok(had_diagnostics)
}

fn write_publish_diagnostics_notification(
    uri: &str,
    diags: &[(usize, usize, usize, String)],
    out: &mut Vec<u8>,
) {
    out.clear();
    let needed = 128usize
        .saturating_add(uri.len())
        .saturating_add(diags.len().saturating_mul(128));
    if out.capacity() < needed {
        out.reserve(needed - out.len());
    }

    out.extend_from_slice(
        br#"{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{"uri":""#,
    );
    escape_json_bytes(uri.as_bytes(), out);

    if diags.is_empty() {
        out.extend_from_slice(br#"","diagnostics":[]}}"#);
        return;
    }

    out.extend_from_slice(br#"","diagnostics":["#);
    for (idx, (line, start_char, end_char, message)) in diags.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        out.extend_from_slice(br#"{"range":{"start":{"line":"#);
        push_usize_ascii(out, *line);
        out.extend_from_slice(br#","character":"#);
        push_usize_ascii(out, *start_char);
        out.extend_from_slice(br#"},"end":{"line":"#);
        push_usize_ascii(out, *line);
        out.extend_from_slice(br#","character":"#);
        push_usize_ascii(out, *end_char);
        out.extend_from_slice(br#"}},"severity":1,"source":"tvek","message":""#);
        escape_json_bytes(message.as_bytes(), out);
        out.extend_from_slice(br#""}"#);
    }

    out.extend_from_slice(b"]}}");
}

/// Stateful forward cursor that converts monotonically increasing byte offsets in `text` into
/// 0-indexed LSP `(line, utf16_character)` positions in a single $O(N)$ pass across `text` (TVEK-21).
struct Utf16PositionCursor<'a> {
    text: &'a str,
    cur_offset: usize,
    cur_line: usize,
    cur_line_start: usize,
    cur_col_offset: usize,
    cur_utf16_col: usize,
}

/// Carry-free 8-byte SWAR equality mask for `\n` (`0x0A`): sets bit 7 (`0x80`) in each byte
/// lane iff that byte equals `b'\n'`, with zero cross-lane borrow/carry propagation.
#[inline(always)]
fn swar_newline_mask(chunk: u64) -> u64 {
    let x = chunk ^ 0x0A0A_0A0A_0A0A_0A0A;
    let lo = (x & 0x7F7F_7F7F_7F7F_7F7F).wrapping_add(0x7F7F_7F7F_7F7F_7F7F);
    !(lo | x | 0x7F7F_7F7F_7F7F_7F7F)
}

impl<'a> Utf16PositionCursor<'a> {
    #[inline]
    fn new(text: &'a str) -> Self {
        Self {
            text,
            cur_offset: 0,
            cur_line: 0,
            cur_line_start: 0,
            cur_col_offset: 0,
            cur_utf16_col: 0,
        }
    }

    fn position_at(&mut self, byte_offset: usize) -> (usize, usize) {
        let clamped = byte_offset.min(self.text.len());
        if clamped < self.cur_offset {
            *self = Self::new(self.text);
        }

        let full_bytes = self.text.as_bytes();
        let slice = &full_bytes[self.cur_offset..clamped];
        let mut newlines_in_slice = 0usize;
        let mut i = 0usize;
        while i + 8 <= slice.len() {
            let chunk = u64::from_ne_bytes(slice[i..i + 8].try_into().unwrap());
            let mask = swar_newline_mask(chunk);
            if mask != 0 {
                newlines_in_slice += mask.count_ones() as usize;
            }
            i += 8;
        }
        while i < slice.len() {
            if slice[i] == b'\n' {
                newlines_in_slice += 1;
            }
            i += 1;
        }

        if newlines_in_slice > 0 {
            self.cur_line += newlines_in_slice;
            let rel_last_nl = slice.iter().rposition(|&b| b == b'\n').unwrap();
            self.cur_line_start = self.cur_offset + rel_last_nl + 1;
            self.cur_col_offset = self.cur_line_start;
            self.cur_utf16_col = 0;
        }
        self.cur_offset = clamped;

        let mut col_end = if clamped > self.cur_line_start
            && full_bytes[clamped - 1] == b'\r'
            && full_bytes.get(clamped) == Some(&b'\n')
        {
            clamped - 1
        } else {
            clamped
        };

        while col_end > self.cur_line_start && !self.text.is_char_boundary(col_end) {
            col_end -= 1;
        }

        if col_end < self.cur_col_offset {
            self.cur_col_offset = self.cur_line_start;
            self.cur_utf16_col = 0;
        }

        if col_end > self.cur_col_offset {
            let delta = &self.text[self.cur_col_offset..col_end];
            if delta.is_ascii() {
                self.cur_utf16_col += delta.len();
            } else {
                self.cur_utf16_col += delta.chars().map(|c| c.len_utf16()).sum::<usize>();
            }
            self.cur_col_offset = col_end;
        }

        (self.cur_line, self.cur_utf16_col)
    }
}

/// Converts a byte offset in `text` into 0-indexed LSP `(line, utf16_character)` coordinates
/// using 8-byte SWAR newline counting and an O(1) ASCII column fast-path (PERF-03 / TVEK-21).
/// Safely snaps `byte_offset` down to the nearest valid UTF-8 character boundary so it can never panic (TVEK-13).
pub fn offset_to_utf16_position(text: &str, byte_offset: usize) -> (usize, usize) {
    Utf16PositionCursor::new(text).position_at(byte_offset)
}

/// Converts a 0-indexed LSP `(target_line, target_utf16_col)` position into a valid UTF-8 byte
/// offset in `text` using 8-byte SWAR newline search and an ASCII column fast-path (PERF-03).
pub fn utf16_position_to_byte_offset(
    text: &str,
    target_line: usize,
    target_utf16_col: usize,
) -> Option<usize> {
    utf16_position_to_byte_offset_from(text, 0, 0, target_line, target_utf16_col)
        .map(|(off, _)| off)
}

/// Resolves `(target_line, target_utf16_col)` starting from `(base_line_start, base_line)`
/// and returns `(resolved_byte_offset, target_line_start_byte)` (`OPT-8`).
fn utf16_position_to_byte_offset_from(
    text: &str,
    base_line_start: usize,
    base_line: usize,
    target_line: usize,
    target_utf16_col: usize,
) -> Option<(usize, usize)> {
    if target_line < base_line || base_line_start > text.len() {
        return None;
    }
    let bytes = text.as_bytes();
    let line_start = if target_line == base_line {
        base_line_start
    } else {
        let mut rem_lines = target_line - base_line;
        let mut i = base_line_start;
        let mut found_start = None;
        while i + 8 <= bytes.len() {
            let chunk = u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
            let mask = swar_newline_mask(chunk);
            if mask != 0 {
                let count = mask.count_ones() as usize;
                if count < rem_lines {
                    rem_lines -= count;
                    i += 8;
                    continue;
                }
                for j in 0..8 {
                    if bytes[i + j] == b'\n' {
                        rem_lines -= 1;
                        if rem_lines == 0 {
                            found_start = Some(i + j + 1);
                            break;
                        }
                    }
                }
                i += 8;
                debug_assert!(found_start.is_some());
                break;
            }
            i += 8;
        }
        if found_start.is_none() {
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    rem_lines -= 1;
                    if rem_lines == 0 {
                        found_start = Some(i + 1);
                        break;
                    }
                }
                i += 1;
            }
        }
        found_start?
    };

    if target_utf16_col == 0 {
        return Some((line_start, line_start));
    }

    // Find the end of `target_line` (excluding trailing `\r\n` or `\n`)
    let rem_bytes = &bytes[line_start..];
    let mut rel_end = 0usize;
    while rel_end + 8 <= rem_bytes.len() {
        let chunk = u64::from_ne_bytes(rem_bytes[rel_end..rel_end + 8].try_into().unwrap());
        if swar_newline_mask(chunk) != 0 {
            break;
        }
        rel_end += 8;
    }
    while rel_end < rem_bytes.len() && rem_bytes[rel_end] != b'\n' {
        rel_end += 1;
    }
    let line_end = if rel_end > 0 && rem_bytes[rel_end - 1] == b'\r' {
        line_start + rel_end - 1
    } else {
        line_start + rel_end
    };

    let line_slice = &text[line_start..line_end];
    if line_slice.is_ascii() {
        return Some((
            line_start + target_utf16_col.min(line_slice.len()),
            line_start,
        ));
    }

    let mut utf16_accum = 0usize;
    for (byte_idx, ch) in line_slice.char_indices() {
        if utf16_accum == target_utf16_col {
            return Some((line_start + byte_idx, line_start));
        }
        if utf16_accum > target_utf16_col {
            return None; // target_utf16_col split a UTF-16 surrogate pair (TVEK-19)
        }
        utf16_accum += ch.len_utf16();
    }
    if utf16_accum > target_utf16_col {
        return None;
    }
    Some((line_end, line_start))
}

/// Computes the 0-indexed LSP `(line, utf16_character)` position at the end of `text`.
fn end_position_utf16(text: &str) -> (usize, usize) {
    offset_to_utf16_position(text, text.len())
}

/// Reads a single `Content-Length` framed JSON-RPC message with strict header and body size caps,
/// duplicate `Content-Length` rejection (TVEK-11), and incremental body allocation (TVEK-10).
pub fn read_lsp_frame<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    let mut line_buf = Vec::with_capacity(128);
    if read_lsp_frame_into(reader, max_body_bytes, &mut body, &mut line_buf)? {
        Ok(Some(body))
    } else {
        Ok(None)
    }
}

/// Reads a single `Content-Length` framed JSON-RPC message into pooled `frame_buf` (`Lever 1`).
/// Enforces DoS safety: never pre-allocates blindly to an untrusted `Content-Length` header
/// before reading bytes (caps initial reservation beyond current capacity at `<= 64 KiB` and
/// grows incrementally in bounded chunks as bytes arrive from `reader`, while reusing warm capacity).
fn read_lsp_frame_into<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
    frame_buf: &mut Vec<u8>,
    line_buf: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;

    loop {
        line_buf.clear();
        let bytes_read = (&mut *reader)
            .take((MAX_HEADER_LINE_BYTES as u64) + 1)
            .read_until(b'\n', line_buf)?;

        if bytes_read == 0 {
            if header_count == 0 && content_length.is_none() {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Unexpected EOF while reading LSP headers",
            ));
        }

        if line_buf.len() > MAX_HEADER_LINE_BYTES || !line_buf.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LSP header line exceeds maximum allowed length",
            ));
        }

        let trimmed = trim_ascii_crlf(line_buf);
        if trimmed.is_empty() {
            break;
        }

        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Too many LSP header fields",
            ));
        }

        let header_str = std::str::from_utf8(trimmed).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid UTF-8 in LSP header line",
            )
        })?;

        if let Some((name, val)) = header_str.split_once(':') {
            if name.trim().eq_ignore_ascii_case("Content-Length") {
                if content_length.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Duplicate Content-Length header in LSP frame",
                    ));
                }
                let len = val.trim().parse::<usize>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid Content-Length header value",
                    )
                })?;
                if len > max_body_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "LSP Content-Length ({}) exceeds maximum allowed size ({})",
                            len, max_body_bytes
                        ),
                    ));
                }
                content_length = Some(len);
            }
        }
    }

    let len = content_length.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Missing Content-Length header in LSP frame",
        )
    })?;

    frame_buf.clear();
    let initial_cap = len.min(MAX_FRAME_PREALLOC_BYTES);
    if frame_buf.capacity() < initial_cap {
        frame_buf.reserve(initial_cap - frame_buf.len());
    }

    let mut remaining = len;
    while remaining > 0 {
        let avail = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Unexpected EOF while reading LSP frame body",
            ));
        }
        let take_n = avail.len().min(remaining).min(MAX_FRAME_PREALLOC_BYTES);
        frame_buf.extend_from_slice(&avail[..take_n]);
        reader.consume(take_n);
        remaining -= take_n;
    }

    Ok(true)
}

#[inline]
fn format_usize_ascii(mut n: usize, dst: &mut [u8; 20]) -> &[u8] {
    if n == 0 {
        dst[19] = b'0';
        return &dst[19..20];
    }
    let mut pos = 20usize;
    while n > 0 {
        pos -= 1;
        dst[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &dst[pos..20]
}

#[inline]
fn push_usize_ascii(out: &mut Vec<u8>, n: usize) {
    let mut tmp = [0u8; 20];
    out.extend_from_slice(format_usize_ascii(n, &mut tmp));
}

fn write_lsp_frame_bytes<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let mut digits = [0u8; 20];
    let len_ascii = format_usize_ascii(payload.len(), &mut digits);
    let mut hdr = [0u8; 40];
    let prefix = b"Content-Length: ";
    hdr[..prefix.len()].copy_from_slice(prefix);
    let end_digits = prefix.len() + len_ascii.len();
    hdr[prefix.len()..end_digits].copy_from_slice(len_ascii);
    hdr[end_digits..end_digits + 4].copy_from_slice(b"\r\n\r\n");
    writer.write_all(&hdr[..end_digits + 4])?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Writes a single `Content-Length` framed JSON-RPC message and flushes the stream.
pub fn write_lsp_frame<W: Write>(writer: &mut W, payload: &str) -> io::Result<()> {
    write_lsp_frame_bytes(writer, payload.as_bytes())
}

fn trim_ascii_crlf(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b'\n' || last == b'\r' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Escapes valid UTF-8 `bytes` as a JSON string body into `out` using SIMD/SWAR plain-ASCII
/// skipping and bulk `extend_from_slice` copies for contiguous safe spans (`>= 0x20` excluding `"` and `\`).
fn escape_json_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    let mut last_flush = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        i += skip_plain_ascii_string_bytes(&bytes[i..]);
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        let escaped: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0C => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1F => None,
            _ => {
                i += 1;
                continue;
            }
        };

        if i > last_flush {
            out.extend_from_slice(&bytes[last_flush..i]);
        }
        if let Some(esc_bytes) = escaped {
            out.extend_from_slice(esc_bytes);
        } else {
            let hex = b"0123456789abcdef";
            let esc_u = [
                b'\\',
                b'u',
                b'0',
                b'0',
                hex[((b >> 4) & 0xF) as usize],
                hex[(b & 0xF) as usize],
            ];
            out.extend_from_slice(&esc_u);
        }
        i += 1;
        last_flush = i;
    }

    if last_flush < bytes.len() {
        out.extend_from_slice(&bytes[last_flush..]);
    }
}

/// Escapes `s` into `out` using an 8-byte SWAR scan and bulk slice copies (PERF-02).
fn escape_json_string(s: &str, out: &mut String) {
    let bytes = s.as_bytes();
    let mut last_flush = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        i += skip_plain_ascii_string_bytes(&bytes[i..]);
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        let escaped: Option<&str> = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0C => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1F => None,
            _ => {
                i += 1;
                continue;
            }
        };

        if i > last_flush {
            out.push_str(&s[last_flush..i]);
        }
        if let Some(esc_str) = escaped {
            out.push_str(esc_str);
        } else {
            let hex = b"0123456789abcdef";
            out.push_str("\\u00");
            out.push(hex[((b >> 4) & 0xF) as usize] as char);
            out.push(hex[(b & 0xF) as usize] as char);
        }
        i += 1;
        last_flush = i;
    }

    if last_flush < s.len() {
        out.push_str(&s[last_flush..]);
    }
}

// --- Zero-Dependency Single-Pass Iterative & Bounded JSON-RPC Value Reader (TVEK-12 / PERF-01 / PERF-02) ---

#[derive(Debug, Clone)]
pub enum RpcValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<RpcValue>),
    Object(Vec<(String, RpcValue)>),
}

impl RpcValue {
    fn get_field(&self, key: &str) -> Option<&RpcValue> {
        match self {
            RpcValue::Object(entries) => {
                entries
                    .iter()
                    .rev()
                    .find_map(|(k, v)| if k == key { Some(v) } else { None })
            }
            _ => None,
        }
    }

    fn remove_field(&mut self, key: &str) -> Option<RpcValue> {
        match self {
            RpcValue::Object(entries) => {
                let idx = entries.iter().rposition(|(k, _)| k == key)?;
                Some(entries.swap_remove(idx).1)
            }
            _ => None,
        }
    }

    fn take_str(&mut self) -> Option<String> {
        match self {
            RpcValue::Str(s) => Some(std::mem::take(s)),
            _ => None,
        }
    }

    fn take_field_str(&mut self, key: &str) -> Option<String> {
        self.remove_field(key).and_then(|mut v| v.take_str())
    }

    fn into_array(self) -> Option<Vec<RpcValue>> {
        match self {
            RpcValue::Array(arr) => Some(arr),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            RpcValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            RpcValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_usize(&self) -> Option<usize> {
        match self {
            RpcValue::Number(n) => n.parse::<usize>().ok(),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[RpcValue]> {
        match self {
            RpcValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }
}

fn serialize_rpc_value(val: &RpcValue) -> String {
    match val {
        RpcValue::Null => "null".to_string(),
        RpcValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        RpcValue::Number(n) => n.clone(),
        RpcValue::Str(s) => {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('"');
            escape_json_string(s, &mut out);
            out.push('"');
            out
        }
        RpcValue::Array(_) | RpcValue::Object(_) => "null".to_string(),
    }
}

enum RpcBuildFrame {
    Object {
        entries: Vec<(String, RpcValue)>,
        seen_keys: Option<HashSet<String>>,
        pending_key: String,
    },
    Array {
        items: Vec<RpcValue>,
    },
}

fn parse_rpc_value(input: &[u8]) -> Option<RpcValue> {
    if input.starts_with(b"\xEF\xBB\xBF") {
        return None;
    }
    let mut parser = RpcParser {
        input,
        pos: 0,
        nodes_parsed: 0,
    };
    let val = parser.parse_root()?;
    parser.skip_ws();
    if parser.pos != input.len() {
        return None;
    }
    Some(val)
}

struct RpcParser<'a> {
    input: &'a [u8],
    pos: usize,
    nodes_parsed: usize,
}

impl<'a> RpcParser<'a> {
    #[inline]
    fn charge_node(&mut self) -> Option<()> {
        self.nodes_parsed = self.nodes_parsed.saturating_add(1);
        if self.nodes_parsed > MAX_RPC_NODES {
            None
        } else {
            Some(())
        }
    }

    #[inline]
    fn skip_ws(&mut self) {
        self.pos += skip_rfc8259_whitespace(&self.input[self.pos..]);
    }

    /// Iterative strict RFC 8259 JSON-RPC envelope parser bounded by `MAX_RPC_DEPTH` and
    /// `MAX_RPC_NODES` (TVEK-12 / PERF-01).
    fn parse_root(&mut self) -> Option<RpcValue> {
        let mut stack: Vec<RpcBuildFrame> = Vec::with_capacity(16);

        'expect_val: loop {
            self.skip_ws();
            let mut current_val = loop {
                self.skip_ws();
                let b = *self.input.get(self.pos)?;
                match b {
                    b'{' => {
                        if stack.len() + 1 > MAX_RPC_DEPTH {
                            return None;
                        }
                        self.charge_node()?;
                        self.pos += 1;
                        self.skip_ws();
                        if *self.input.get(self.pos)? == b'}' {
                            self.pos += 1;
                            break RpcValue::Object(Vec::new());
                        }
                        let key = self.parse_string()?;
                        self.skip_ws();
                        if *self.input.get(self.pos)? != b':' {
                            return None;
                        }
                        self.pos += 1;
                        stack.push(RpcBuildFrame::Object {
                            entries: Vec::new(),
                            seen_keys: None,
                            pending_key: key,
                        });
                    }
                    b'[' => {
                        if stack.len() + 1 > MAX_RPC_DEPTH {
                            return None;
                        }
                        self.charge_node()?;
                        self.pos += 1;
                        self.skip_ws();
                        if *self.input.get(self.pos)? == b']' {
                            self.pos += 1;
                            break RpcValue::Array(Vec::new());
                        }
                        stack.push(RpcBuildFrame::Array { items: Vec::new() });
                    }
                    b'"' => {
                        self.charge_node()?;
                        break RpcValue::Str(self.parse_string()?);
                    }
                    b't' => {
                        self.charge_node()?;
                        if !self.input[self.pos..].starts_with(b"true") {
                            return None;
                        }
                        self.pos += 4;
                        if self.pos < self.input.len() && is_ident_continue(self.input[self.pos]) {
                            return None;
                        }
                        break RpcValue::Bool(true);
                    }
                    b'f' => {
                        self.charge_node()?;
                        if !self.input[self.pos..].starts_with(b"false") {
                            return None;
                        }
                        self.pos += 5;
                        if self.pos < self.input.len() && is_ident_continue(self.input[self.pos]) {
                            return None;
                        }
                        break RpcValue::Bool(false);
                    }
                    b'n' => {
                        self.charge_node()?;
                        if !self.input[self.pos..].starts_with(b"null") {
                            return None;
                        }
                        self.pos += 4;
                        if self.pos < self.input.len() && is_ident_continue(self.input[self.pos]) {
                            return None;
                        }
                        break RpcValue::Null;
                    }
                    b'-' | b'0'..=b'9' => {
                        self.charge_node()?;
                        break RpcValue::Number(self.parse_number()?);
                    }
                    _ => return None,
                }
            };

            while let Some(frame) = stack.last_mut() {
                self.skip_ws();
                match frame {
                    RpcBuildFrame::Object {
                        entries,
                        seen_keys,
                        pending_key,
                    } => {
                        let key = std::mem::take(pending_key);
                        if let Some(set) = seen_keys {
                            if !set.insert(key.clone()) {
                                return None;
                            }
                        } else {
                            if entries.iter().any(|(k, _)| k == &key) {
                                return None;
                            }
                            if entries.len() >= 8 {
                                let mut set = HashSet::with_capacity(16);
                                for (existing_k, _) in entries.iter() {
                                    set.insert(existing_k.clone());
                                }
                                set.insert(key.clone());
                                *seen_keys = Some(set);
                            }
                        }
                        entries.push((key, current_val));
                        match *self.input.get(self.pos)? {
                            b',' => {
                                self.pos += 1;
                                self.skip_ws();
                                let next_key = self.parse_string()?;
                                self.skip_ws();
                                if *self.input.get(self.pos)? != b':' {
                                    return None;
                                }
                                self.pos += 1;
                                if let Some(RpcBuildFrame::Object { pending_key, .. }) =
                                    stack.last_mut()
                                {
                                    *pending_key = next_key;
                                }
                                continue 'expect_val;
                            }
                            b'}' => {
                                self.pos += 1;
                                if let Some(RpcBuildFrame::Object { entries, .. }) = stack.pop() {
                                    current_val = RpcValue::Object(entries);
                                } else {
                                    unreachable!();
                                }
                            }
                            _ => return None,
                        }
                    }
                    RpcBuildFrame::Array { items } => {
                        items.push(current_val);
                        match *self.input.get(self.pos)? {
                            b',' => {
                                self.pos += 1;
                                continue 'expect_val;
                            }
                            b']' => {
                                self.pos += 1;
                                if let Some(RpcBuildFrame::Array { items }) = stack.pop() {
                                    current_val = RpcValue::Array(items);
                                } else {
                                    unreachable!();
                                }
                            }
                            _ => return None,
                        }
                    }
                }
            }

            return Some(current_val);
        }
    }

    fn parse_number(&mut self) -> Option<String> {
        let start = self.pos;
        if self.input[self.pos] == b'-' {
            self.pos += 1;
            if self.pos >= self.input.len() || self.input[self.pos] == b'.' {
                return None;
            }
        }
        match *self.input.get(self.pos)? {
            b'0' => {
                self.pos += 1;
                if self.pos < self.input.len() && self.input[self.pos].is_ascii_digit() {
                    return None;
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while self.pos < self.input.len() && self.input[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.pos < self.input.len() && self.input[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.input.len() || !self.input[self.pos].is_ascii_digit() {
                return None;
            }
            while self.pos < self.input.len() && self.input[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.input.len()
            && (self.input[self.pos] == b'e' || self.input[self.pos] == b'E')
        {
            self.pos += 1;
            if self.pos < self.input.len()
                && (self.input[self.pos] == b'+' || self.input[self.pos] == b'-')
            {
                self.pos += 1;
            }
            if self.pos >= self.input.len() || !self.input[self.pos].is_ascii_digit() {
                return None;
            }
            while self.pos < self.input.len() && self.input[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.input.len()
            && (self.input[self.pos] == b'.' || is_ident_continue(self.input[self.pos]))
        {
            return None;
        }
        std::str::from_utf8(&self.input[start..self.pos])
            .ok()
            .map(ToString::to_string)
    }

    /// Strict RFC 8259 string parser with SIMD/SWAR scanning, zero-escape single-memcpy
    /// fast-path, and `Vec<u8>` bulk slice appending + single-pass `String::from_utf8` validation
    /// for escaped strings (PERF-01 / PERF-02 / Lever 1).
    fn parse_string(&mut self) -> Option<String> {
        if *self.input.get(self.pos)? != b'"' {
            return None;
        }
        self.pos += 1;
        let start = self.pos;

        // Scan initial unescaped run
        loop {
            self.pos += skip_plain_ascii_string_bytes(&self.input[self.pos..]);
            if self.pos >= self.input.len() {
                return None;
            }
            let b = self.input[self.pos];
            if b == b'"' {
                let s = std::str::from_utf8(&self.input[start..self.pos]).ok()?;
                self.pos += 1;
                return Some(s.to_owned());
            }
            if b == b'\\' {
                break;
            }
            if b < 0x20 {
                return None;
            }
            self.pos += 1;
        }

        // Escaped path: scan ahead to the closing unescaped `"` of THIS string so `out: Vec<u8>`
        // is pre-sized strictly to `raw_escaped_len = close_quote - start` (never remaining frame bytes),
        // copy unescaped spans in bulk via `extend_from_slice`, and validate UTF-8 once at the end.
        let rel_close = find_closing_quote_offset(&self.input[self.pos..])?;
        let raw_escaped_len = (self.pos - start).saturating_add(rel_close);

        let mut out: Vec<u8> = Vec::with_capacity(raw_escaped_len);
        out.extend_from_slice(&self.input[start..self.pos]);

        loop {
            self.pos += 1; // skip `\`
            let esc = *self.input.get(self.pos)?;
            self.pos += 1;
            match esc {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'/' => out.push(b'/'),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0C),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'u' => {
                    let code = self.read_hex4()?;
                    if (0xDC00..=0xDFFF).contains(&code) {
                        return None;
                    }
                    let ch = if (0xD800..=0xDBFF).contains(&code) {
                        if self.pos + 2 > self.input.len()
                            || self.input[self.pos] != b'\\'
                            || self.input[self.pos + 1] != b'u'
                        {
                            return None;
                        }
                        self.pos += 2; // skip `\u`
                        let low = self.read_hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return None;
                        }
                        let combined =
                            0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        char::from_u32(combined)?
                    } else {
                        char::from_u32(code as u32)?
                    };
                    let mut utf8_buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
                }
                _ => return None,
            }

            let run_start = self.pos;
            loop {
                self.pos += skip_plain_ascii_string_bytes(&self.input[self.pos..]);
                if self.pos >= self.input.len() {
                    return None;
                }
                let b = self.input[self.pos];
                if b == b'"' {
                    if self.pos > run_start {
                        out.extend_from_slice(&self.input[run_start..self.pos]);
                    }
                    self.pos += 1;
                    let max_extra = (out.len() / 4).clamp(64, MAX_EDIT_SLACK_BYTES * 2);
                    if out.capacity() > out.len().saturating_add(max_extra) {
                        let slack = (out.len() / 16).min(MAX_EDIT_SLACK_BYTES);
                        out.shrink_to(out.len().saturating_add(slack));
                    }
                    return String::from_utf8(out).ok();
                }
                if b == b'\\' {
                    if self.pos > run_start {
                        out.extend_from_slice(&self.input[run_start..self.pos]);
                    }
                    break;
                }
                if b < 0x20 {
                    return None;
                }
                self.pos += 1;
            }
        }
    }

    fn read_hex4(&mut self) -> Option<u16> {
        if self.pos + 4 > self.input.len() {
            return None;
        }
        let mut val = 0u16;
        for i in 0..4 {
            let b = self.input[self.pos + i];
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return None,
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Some(val)
    }
}

/// Scans forward from the first `\` in an escaped string (skipping `\` + escaped byte) to find
/// the unescaped closing `"` of that string so `Vec::with_capacity` reserves only that string's raw span.
#[inline]
fn find_closing_quote_offset(slice: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < slice.len() {
        i += skip_plain_ascii_string_bytes(&slice[i..]);
        if i >= slice.len() {
            return None;
        }
        match slice[i] {
            b'"' => return Some(i),
            b'\\' => {
                if i + 1 >= slice.len() {
                    return None;
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame_msg(json: &str) -> String {
        format!("Content-Length: {}\r\n\r\n{}", json.len(), json)
    }

    fn read_all_frames(raw_output: &[u8]) -> Vec<RpcValue> {
        let mut cursor = Cursor::new(raw_output);
        let mut frames = Vec::new();
        while let Some(body) = read_lsp_frame(&mut cursor, DEFAULT_MAX_INPUT_BYTES).unwrap() {
            frames.push(parse_rpc_value(&body).unwrap());
        }
        frames
    }

    #[test]
    fn test_lsp_initialize_and_shutdown_lifecycle() {
        let mut input_stream = String::new();
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"sortKeys":true}}}"#,
        ));
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#,
        ));
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"shutdown","params":null}"#,
        ));
        input_stream.push_str(&frame_msg(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(input_stream.into_bytes());
        let mut writer = Vec::new();
        let exit_code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(exit_code, 0);

        let responses = read_all_frames(&writer);
        assert_eq!(responses.len(), 2);

        assert_eq!(
            responses[0]
                .get_field("result")
                .and_then(|r| r.get_field("capabilities"))
                .and_then(|c| c.get_field("documentFormattingProvider"))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(matches!(
            responses[1].get_field("result"),
            Some(RpcValue::Null)
        ));

        let uninit_exit = frame_msg(r#"{"jsonrpc":"2.0","method":"exit"}"#);
        let mut reader2 = Cursor::new(uninit_exit.into_bytes());
        let mut writer2 = Vec::new();
        let code2 = run_server_loop(&mut reader2, &mut writer2, LspConfig::default()).unwrap();
        assert_eq!(code2, 1);
    }

    #[test]
    fn test_lsp_did_open_change_close_diagnostics() {
        let mut input_stream = String::new();
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        // 1. Open document with UTF-16 astral emoji ("😀" = 2 UTF-16 code units) + trailing comma
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///test.json","languageId":"json","version":1,"text":"{\"😀\": 1,}"}}}"#,
        ));
        // 2. Fix syntax error via didChange
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///test.json","version":2},"contentChanges":[{"text":"{\"😀\": 1}"}]}}"#,
        ));
        // 3. Close document
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///test.json"}}}"#,
        ));

        let mut reader = Cursor::new(input_stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();

        let frames = read_all_frames(&writer);
        // Frame 0 is initialize response; Frame 1 is didOpen error diagnostic;
        // Frame 2 is didChange clearing diagnostics (`[]`). Because the document is now clean,
        // didClose emits no redundant `publishDiagnostics([])` (Lever 3).
        assert_eq!(frames.len(), 3);

        let diags_1 = frames[1]
            .get_field("params")
            .and_then(|p| p.get_field("diagnostics"))
            .and_then(|d| d.as_array())
            .unwrap();
        assert_eq!(diags_1.len(), 1);
        let start_char = diags_1[0]
            .get_field("range")
            .and_then(|r| r.get_field("start"))
            .and_then(|s| s.get_field("character"))
            .and_then(|c| c.as_usize())
            .unwrap();
        assert_eq!(start_char, 8);

        let diags_2 = frames[2]
            .get_field("params")
            .and_then(|p| p.get_field("diagnostics"))
            .and_then(|d| d.as_array())
            .unwrap();
        assert!(diags_2.is_empty());
    }

    #[test]
    fn test_lsp_formatting_spaces_tabs_and_sort_keys() {
        let mut input_stream = String::new();
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"sortKeys":true}}}"#,
        ));
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///fmt.json","languageId":"json","version":1,"text":"{\"b\":2,\"a\":1}"}}}"#,
        ));
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fmt.json"},"options":{"tabSize":4,"insertSpaces":true}}}"#,
        ));
        input_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fmt.json"},"options":{"tabSize":4,"insertSpaces":false}}}"#,
        ));

        let mut reader = Cursor::new(input_stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();

        let frames = read_all_frames(&writer);
        assert_eq!(frames.len(), 4);

        let edits_4 = frames[2]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(
            edits_4[0].get_field("newText").and_then(|v| v.as_str()),
            Some("{\n    \"a\": 1,\n    \"b\": 2\n}\n")
        );

        let edits_tab = frames[3]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(
            edits_tab[0].get_field("newText").and_then(|v| v.as_str()),
            Some("{\n\t\"a\": 1,\n\t\"b\": 2\n}\n")
        );
    }

    #[test]
    fn test_lsp_bounded_content_length_and_invalid_headers() {
        let oversized_frame = "Content-Length: 999999999\r\n\r\n{}";
        let mut reader = Cursor::new(oversized_frame.as_bytes());
        let err = read_lsp_frame(&mut reader, 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds maximum allowed size"));
    }

    #[test]
    fn test_tvek_10_clamp_init_max_size_and_incremental_frame_read() {
        // Host starts server with max_input_bytes = 1024. Client tries to escalate maxSize to 999_999_999.
        let mut cfg = LspConfig {
            max_input_bytes: 1024,
            ..LspConfig::default()
        };
        let opts = parse_rpc_value(br#"{"maxSize": 999999999}"#).unwrap();
        apply_initialization_options(&mut cfg, &opts, 1024);
        assert_eq!(cfg.max_input_bytes, 1024);

        // Client can still lower maxSize below the host ceiling
        let opts_lower = parse_rpc_value(br#"{"maxSize": 512}"#).unwrap();
        apply_initialization_options(&mut cfg, &opts_lower, 1024);
        assert_eq!(cfg.max_input_bytes, 512);

        // Truncated frame claiming a large Content-Length must fail with UnexpectedEof without OOM
        let truncated_frame = "Content-Length: 50000000\r\n\r\n{}";
        let mut reader = Cursor::new(truncated_frame.as_bytes());
        let err = read_lsp_frame(&mut reader, 60_000_000).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn test_tvek_11_evict_stale_doc_on_rejected_did_change_and_reject_dup_content_length() {
        // 1. Duplicate Content-Length header must be rejected
        let dup_cl = "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        let mut dup_reader = Cursor::new(dup_cl.as_bytes());
        let dup_err = read_lsp_frame(&mut dup_reader, 1024).unwrap_err();
        assert_eq!(dup_err.kind(), io::ErrorKind::InvalidData);
        assert!(dup_err.to_string().contains("Duplicate Content-Length"));

        // 2. When didChange exceeds max_input_bytes, stale cached document must be evicted
        let small_cfg = LspConfig {
            max_input_bytes: 32,
            ..LspConfig::default()
        };
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///a.json","languageId":"json","version":1,"text":"{\"a\":1}"}}}"#,
        ));
        // Send oversized didChange (> 32 bytes)
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///a.json","version":2},"contentChanges":[{"text":"{\"very_long_key_exceeding_32_byte_limit\": 1234567890}"}]}}"#,
        ));
        // Request formatting — must return empty edits `[]` rather than formatting stale `{"a":1}`
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///a.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, small_cfg).unwrap();

        let frames = read_all_frames(&writer);
        // Frame 0: initialize, Frame 1: didOpen diag ([]), Frame 2: didChange size-error diag, Frame 3: formatting result ([])
        assert_eq!(frames.len(), 4);
        let fmt_edits = frames[3]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert!(
            fmt_edits.is_empty(),
            "Formatting must not use stale document after rejected didChange"
        );
    }

    #[test]
    fn test_tvek_12_rpc_parser_depth_and_node_caps() {
        // Nesting > MAX_RPC_DEPTH (32) in JSON-RPC envelope is rejected
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert!(parse_rpc_value(deep.as_bytes()).is_none());

        // Array with > MAX_RPC_NODES (10,000) elements in JSON-RPC envelope is rejected
        let mut many_nodes = String::from("[0");
        for _ in 0..10_005 {
            many_nodes.push_str(",0");
        }
        many_nodes.push(']');
        assert!(parse_rpc_value(many_nodes.as_bytes()).is_none());
    }

    #[test]
    fn test_tvek_13_utf8_char_boundary_safety_and_pre_initialize_check() {
        // Calling offset_to_utf16_position with byte_offset inside a 4-byte UTF-8 sequence ("😀" = bytes 0..4)
        // must never panic and must snap cleanly to the start of the character
        let text = "😀hello";
        for mid_offset in 1..4 {
            assert_eq!(offset_to_utf16_position(text, mid_offset), (0, 0));
        }
        assert_eq!(offset_to_utf16_position(text, 4), (0, 2));

        // Sending a request before `initialize` must return JSON-RPC error -32002 (ServerNotInitialized)
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":99,"method":"textDocument/formatting","params":{}}"#,
        ));
        stream.push_str(&frame_msg(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let code = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        assert_eq!(code, 1);

        let frames = read_all_frames(&writer);
        assert_eq!(frames.len(), 1);
        let err_str = frames[0]
            .get_field("error")
            .and_then(|e| e.get_field("code"))
            .map(serialize_rpc_value);
        assert_eq!(err_str.as_deref(), Some("-32002"));
    }

    #[test]
    fn test_perf_01_02_03_incremental_sync_and_single_pass_rpc() {
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        // 1. Open document with multi-line JSON including UTF-16 astral emoji ("😀" = 2 UTF-16 units)
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///inc.json","languageId":"json","version":1,"text":"{\n  \"😀\": 1,\n  \"b\": 2\n}\n"}}}"#,
        ));
        // 2. Apply incremental range edits:
        //    - Change `1` on line 1 (after `  "😀": `, which is 2 + 1 + 2 + 3 = 8 UTF-16 units, col 8..9) to `10`
        //    - Change `2` on line 2 (after `  "b": `, col 7..8) to `20`
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///inc.json","version":2},"contentChanges":[{"range":{"start":{"line":1,"character":8},"end":{"line":1,"character":9}},"text":"10"},{"range":{"start":{"line":2,"character":7},"end":{"line":2,"character":8}},"text":"20"}]}}"#,
        ));
        // 3. Request formatting with tabSize: 4 to verify the incrementally updated buffer
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///inc.json"},"options":{"tabSize":4,"insertSpaces":true}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();

        let frames = read_all_frames(&writer);
        assert_eq!(frames.len(), 4);

        // Verify initialize advertises textDocumentSync.change == 2 (Incremental)
        let sync_change = frames[0]
            .get_field("result")
            .and_then(|r| r.get_field("capabilities"))
            .and_then(|c| c.get_field("textDocumentSync"))
            .and_then(|s| s.get_field("change"))
            .and_then(|v| v.as_usize());
        assert_eq!(sync_change, Some(2));

        let edits = frames[3]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(
            edits[0].get_field("newText").and_then(|v| v.as_str()),
            Some("{\n    \"😀\": 10,\n    \"b\": 20\n}\n")
        );

        // Verify single-pass RpcParser strictly rejects malformed JSON-RPC tokens
        assert!(parse_rpc_value(br#"{"id": 01}"#).is_none());
        assert!(parse_rpc_value(br#"{"id": 1, "id": 2}"#).is_none());
        assert!(parse_rpc_value(br#"{"id": "\uD800"}"#).is_none());
        assert!(parse_rpc_value(br#"{"id": truefalse}"#).is_none());
        assert!(parse_rpc_value(b"\xEF\xBB\xBF{}").is_none());
    }

    #[test]
    fn test_tvek_19_and_tvek_20_unopened_ranged_edit_mid_surrogate_and_large_rpc_object() {
        // 1. Mid-surrogate UTF-16 column offset must return None instead of snapping (TVEK-19)
        let emoji_line = "\"😀\": 1\n";
        assert_eq!(utf16_position_to_byte_offset(emoji_line, 0, 0), Some(0));
        assert_eq!(utf16_position_to_byte_offset(emoji_line, 0, 1), Some(1));
        assert_eq!(utf16_position_to_byte_offset(emoji_line, 0, 2), None); // `"` is col 0..1, `😀` is col 1..3
        assert_eq!(utf16_position_to_byte_offset(emoji_line, 0, 3), Some(5));

        // 2. Ranged didChange on an unopened document must be rejected and NOT populate `documents` (TVEK-19)
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///unopened.json","version":2},"contentChanges":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"text":"{}"}]}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///unopened.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();
        let frames = read_all_frames(&writer);
        assert_eq!(frames.len(), 2);
        // Formatting unopened document must return `null` result, not a full-document replacement
        assert_eq!(
            frames[1]
                .get_field("result")
                .map(serialize_rpc_value)
                .as_deref(),
            Some("null")
        );

        // 3. Large RPC object (> 8 keys) duplicate detection via O(N) HashSet (TVEK-20)
        let mut obj = String::from("{");
        for i in 0..32 {
            if i > 0 {
                obj.push(',');
            }
            obj.push_str(&format!("\"key_{:02}\":{}", i, i));
        }
        let mut dup_obj = obj.clone();
        dup_obj.push_str(",\"key_15\":99}");
        obj.push('}');
        assert!(parse_rpc_value(obj.as_bytes()).is_some());
        assert!(parse_rpc_value(dup_obj.as_bytes()).is_none());
    }

    #[test]
    fn test_multi_diagnostic_recovery_lsp_and_lint() {
        // Document with 3 distinct local errors in --strict mode:
        // 1. Line comment in strict mode
        // 2. Duplicate key "a"
        // 3. Trailing comma before '}'
        let doc = "{\n  // strict mode comment\n  \"a\": 1,\n  \"a\": 2,\n}\n";
        let errs =
            lint_json_multi_with_options(doc.as_bytes(), false, DEFAULT_MAX_OUTPUT_BYTES, 50);
        assert_eq!(errs.len(), 3);
        assert!(errs[0].message.contains("Comments are not allowed"));
        assert!(errs[1].message.contains("Duplicate object key"));
        assert!(errs[2].message.contains("Trailing comma"));

        // Verify tvek server publishes all 3 diagnostics in a single publishDiagnostics notification
        let strict_cfg = LspConfig {
            allow_comments: false,
            ..LspConfig::default()
        };
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///multi.json","languageId":"json","version":1,"text":"{\n  // strict mode comment\n  \"a\": 1,\n  \"a\": 2,\n}\n"}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, strict_cfg).unwrap();

        let frames = read_all_frames(&writer);
        assert_eq!(frames.len(), 2);
        let diags = frames[1]
            .get_field("params")
            .and_then(|p| p.get_field("diagnostics"))
            .and_then(|d| d.as_array())
            .unwrap();
        assert_eq!(diags.len(), 3);
    }

    #[test]
    fn test_tvek_21_linear_multi_diagnostic_and_utf16_cursor() {
        // Document with multiple errors on the same line (including 4-byte UTF-8 emojis -> 2 UTF-16 code units)
        // and across subsequent lines to verify monotonic O(N) LineColCursor + Utf16PositionCursor accuracy.
        let doc = concat!(
            "{\n",
            "  \"🚀\": 1, \"🚀\": 2, \"🚀\": 3,\n",
            "  // strict comment\n",
            "  \"b\": 1, \"b\": 2,\n",
            "}\n"
        );
        let errs =
            lint_json_multi_with_options(doc.as_bytes(), false, DEFAULT_MAX_OUTPUT_BYTES, 50);
        assert_eq!(errs.len(), 5);

        // Verify every multi-diagnostic error's (line, col) exactly matches single-shot SyntaxError::new
        for err in &errs {
            let single = crate::error::SyntaxError::new("check", err.offset, doc.as_bytes());
            assert_eq!(
                (err.line, err.col),
                (single.line, single.col),
                "LineColCursor mismatch at offset {}",
                err.offset
            );
        }

        // Verify incremental Utf16PositionCursor matches single-shot offset_to_utf16_position at every offset
        let mut cursor = Utf16PositionCursor::new(doc);
        for err in &errs {
            let inc_pos = cursor.position_at(err.offset);
            let single_pos = offset_to_utf16_position(doc, err.offset);
            assert_eq!(
                inc_pos, single_pos,
                "Utf16PositionCursor mismatch at offset {}",
                err.offset
            );
        }
    }

    #[test]
    fn test_lsp_code_action_quickfix_and_fix_all() {
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        // 1. Open document with UTF-8 BOM + trailing commas in array and object
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///fix.json","languageId":"json","version":1,"text":"\uFEFF{\"arr\": [1, 2, 3,],}"}}}"#,
        ));
        // 2. Request code actions on fixable document (default / unfiltered -> 1 quickfix action)
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///fix.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":10}},"context":{"diagnostics":[]}}}"#,
        ));
        // 3. Request code actions with context.only = ["source.fixAll.tvek"] -> 1 source.fixAll.tvek action
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///fix.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":10}},"context":{"diagnostics":[],"only":["source.fixAll.tvek"]}}}"#,
        ));
        // 4. Request code actions with context.only = ["refactor"] -> [] without running formatter
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///fix.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":10}},"context":{"diagnostics":[],"only":["refactor"]}}}"#,
        ));
        // 5. Open an already-valid document and verify codeAction returns [] via O(1) has_diagnostics cache
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///valid.json","languageId":"json","version":1,"text":"{\"a\": 1}\n"}}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///valid.json"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":5}},"context":{"diagnostics":[]}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();

        let frames = read_all_frames(&writer);
        // Frame 0: initialize
        // Frame 1: didOpen diag (fix.json)
        // Frame 2: codeAction default (fix.json -> quickfix)
        // Frame 3: codeAction only=["source.fixAll.tvek"] (fix.json -> source.fixAll.tvek)
        // Frame 4: codeAction only=["refactor"] (fix.json -> [])
        // Frame 5: didOpen diag (valid.json)
        // Frame 6: codeAction (valid.json -> [])
        assert_eq!(frames.len(), 7);

        // Verify initialize advertises codeActionProvider
        let kinds = frames[0]
            .get_field("result")
            .and_then(|r| r.get_field("capabilities"))
            .and_then(|c| c.get_field("codeActionProvider"))
            .and_then(|cap| cap.get_field("codeActionKinds"))
            .and_then(|k| k.as_array())
            .unwrap();
        assert_eq!(kinds.len(), 3);

        // Verify default codeAction response for fix.json contains a single quickfix action (TVEK-22)
        let quickfix_actions = frames[2]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(quickfix_actions.len(), 1);
        assert_eq!(
            quickfix_actions[0]
                .get_field("kind")
                .and_then(|v| v.as_str()),
            Some("quickfix")
        );
        assert_eq!(
            quickfix_actions[0]
                .get_field("isPreferred")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        let changes = quickfix_actions[0]
            .get_field("edit")
            .and_then(|e| e.get_field("changes"))
            .and_then(|c| c.get_field("file:///fix.json"))
            .and_then(|arr| arr.as_array())
            .unwrap();
        assert_eq!(
            changes[0].get_field("newText").and_then(|v| v.as_str()),
            Some("{\n  \"arr\": [1, 2, 3]\n}\n")
        );

        // Verify context.only = ["source.fixAll.tvek"] returns a single source.fixAll.tvek action
        let fix_all_actions = frames[3]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(fix_all_actions.len(), 1);
        assert_eq!(
            fix_all_actions[0]
                .get_field("kind")
                .and_then(|v| v.as_str()),
            Some("source.fixAll.tvek")
        );
        assert!(fix_all_actions[0].get_field("isPreferred").is_none());

        // Verify context.only = ["refactor"] returns []
        let refactor_actions = frames[4]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert!(refactor_actions.is_empty());

        // Verify codeAction response for valid.json is empty
        let valid_actions = frames[6]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert!(valid_actions.is_empty());
    }

    #[test]
    fn test_lsp_formatting_jsonc_blank_lines_and_idempotency() {
        let raw_doc = concat!(
            "// File header\n",
            "{\n",
            "  // First key comment\n",
            "  \"a\": [1, 2], // inline a\n",
            "  // Second key group 1\n",
            "\n",
            "  // Second key group 2\n",
            "  \"b\": [\n",
            "    10,\n",
            "    /* before 20 */\n",
            "    20\n",
            "    // end of b\n",
            "  ]\n",
            "  // end of root\n",
            "} // inline root\n",
            "// EOF footer\n",
        );
        let expected_formatted = concat!(
            "// File header\n",
            "{\n",
            "  // First key comment\n",
            "  \"a\": [1, 2], // inline a\n",
            "\n",
            "  // Second key group 1\n",
            "  // Second key group 2\n",
            "  \"b\": [\n",
            "    10,\n",
            "\n",
            "    /* before 20 */\n",
            "    20\n",
            "\n",
            "    // end of b\n",
            "  ]\n",
            "\n",
            "  // end of root\n",
            "} // inline root\n",
            "\n",
            "// EOF footer\n",
        );

        let mut esc_raw = String::new();
        escape_json_string(raw_doc, &mut esc_raw);
        let mut esc_formatted = String::new();
        escape_json_string(expected_formatted, &mut esc_formatted);

        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///cfg.jsonc","languageId":"jsonc","version":1,"text":"{}"}}}}}}"#,
            esc_raw
        )));
        // 1. Format unformatted JSONC document -> returns single full-document TextEdit
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///cfg.jsonc"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        // 2. Apply formatted text via didChange and format again -> returns `[]` (idempotent no-op)
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"file:///cfg.jsonc","version":2}},"contentChanges":[{{"text":"{}"}}]}}}}"#,
            esc_formatted
        )));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///cfg.jsonc"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();

        let frames = read_all_frames(&writer);
        // Frame 0: initialize, Frame 1: didOpen diag, Frame 2: formatting #1, Frame 3: didChange diag, Frame 4: formatting #2
        assert_eq!(frames.len(), 5);

        let first_edits = frames[2]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(first_edits.len(), 1);
        assert_eq!(
            first_edits[0].get_field("newText").and_then(|v| v.as_str()),
            Some(expected_formatted)
        );

        let second_edits = frames[4]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert!(
            second_edits.is_empty(),
            "Second textDocument/formatting on already-formatted JSONC must return []"
        );
    }

    #[test]
    fn test_lsp_code_action_and_tab_formatting_jsonc_blank_lines_convergence() {
        let broken_jsonc = concat!(
            "\u{FEFF}// header\n",
            "{\n",
            "  \"b\": [1, 2,], // inline on b\n",
            "  // group 1\n",
            "\n",
            "  // group 2\n",
            "  \"a\": 10 /* before comma */, // after comma\n",
            "  // obj footer\n",
            "}\n",
            "// eof\n",
        );
        let expected_fixed = concat!(
            "// header\n",
            "{\n",
            "  // group 1\n",
            "  // group 2\n",
            "  \"a\": 10, /* before comma */ // after comma\n",
            "  \"b\": [1, 2] // inline on b\n",
            "\n",
            "  // obj footer\n",
            "}\n",
            "\n",
            "// eof\n",
        );
        let expected_tabs = concat!(
            "// header\n",
            "{\n",
            "\t// group 1\n",
            "\t// group 2\n",
            "\t\"a\": 10, /* before comma */ // after comma\n",
            "\t\"b\": [1, 2] // inline on b\n",
            "\n",
            "\t// obj footer\n",
            "}\n",
            "\n",
            "// eof\n",
        );

        let mut esc_broken = String::new();
        escape_json_string(broken_jsonc, &mut esc_broken);
        let mut esc_fixed = String::new();
        escape_json_string(expected_fixed, &mut esc_fixed);
        let mut esc_tabs = String::new();
        escape_json_string(expected_tabs, &mut esc_tabs);

        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"initializationOptions":{"sortKeys":true}}}"#,
        ));
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///fix.jsonc","languageId":"jsonc","version":1,"text":"{}"}}}}}}"#,
            esc_broken
        )));
        // 1. Request quickfix codeAction -> repairs BOM + trailing commas, sorts keys, and emits canonical comment blank lines
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///fix.jsonc"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"context":{"diagnostics":[]}}}"#,
        ));
        // 2. Apply fixed text via didChange -> diagnostics clear, and 2-space formatting is an idempotent no-op (`[]`)
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"file:///fix.jsonc","version":2}},"contentChanges":[{{"text":"{}"}}]}}}}"#,
            esc_fixed
        )));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fix.jsonc"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        // 3. Reformat with `insertSpaces: false` (tabs) -> blank lines remain strictly empty (`\n\n\t// obj footer`)
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fix.jsonc"},"options":{"tabSize":4,"insertSpaces":false}}}"#,
        ));
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"file:///fix.jsonc","version":3}},"contentChanges":[{{"text":"{}"}}]}}}}"#,
            esc_tabs
        )));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fix.jsonc"},"options":{"tabSize":4,"insertSpaces":false}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, LspConfig::default()).unwrap();

        let frames = read_all_frames(&writer);
        // 0: init, 1: didOpen diag, 2: codeAction, 3: didChange diag, 4: fmt spaces, 5: fmt tabs #1, 6: didChange diag, 7: fmt tabs #2
        assert_eq!(frames.len(), 8);

        let actions = frames[2]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(actions.len(), 1);
        let edit_text = actions[0]
            .get_field("edit")
            .and_then(|e| e.get_field("changes"))
            .and_then(|c| c.get_field("file:///fix.jsonc"))
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
            .and_then(|e| e.get_field("newText"))
            .and_then(|v| v.as_str());
        assert_eq!(edit_text, Some(expected_fixed));

        let clear_diags = frames[3]
            .get_field("params")
            .and_then(|p| p.get_field("diagnostics"))
            .and_then(|d| d.as_array())
            .unwrap();
        assert!(clear_diags.is_empty());

        let space_fmt_edits = frames[4]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert!(
            space_fmt_edits.is_empty(),
            "Formatting after codeAction must return [] without drift"
        );

        let tab_fmt_edits = frames[5]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert_eq!(tab_fmt_edits.len(), 1);
        assert_eq!(
            tab_fmt_edits[0]
                .get_field("newText")
                .and_then(|v| v.as_str()),
            Some(expected_tabs)
        );

        let tab_fmt_second = frames[7]
            .get_field("result")
            .and_then(|r| r.as_array())
            .unwrap();
        assert!(tab_fmt_second.is_empty());
    }

    #[test]
    fn test_swar_newline_mask_and_utf16_offset_carry_freedom() {
        for lane in 0..8usize {
            for b in 0..=255u8 {
                for fill in [b'a', b'\n', 0x0Bu8, 0x8Au8, 0x8Bu8, 0x00u8, 0x7Fu8, 0xFFu8] {
                    let mut bytes = [fill; 8];
                    bytes[lane] = b;
                    let expected = bytes.iter().filter(|&&c| c == b'\n').count() as u32;
                    let mask = swar_newline_mask(u64::from_ne_bytes(bytes));
                    assert_eq!(mask & !0x8080_8080_8080_8080, 0);
                    assert_eq!(mask.count_ones(), expected);
                }
            }
        }

        // Multi-line roundtrip with 0x0B bytes immediately following '\n' across alignments
        for pad in 0..=8usize {
            let doc = format!(
                "{}\n\x0b\x0b\x0b\x0b\x0b\x0b\n\"ok\": 1\n\"end\": 2",
                " ".repeat(pad)
            );
            let line2_off = doc.find("\"ok\"").unwrap();
            let line3_off = doc.find("\"end\"").unwrap();
            assert_eq!(offset_to_utf16_position(&doc, line2_off), (2, 0));
            assert_eq!(offset_to_utf16_position(&doc, line3_off), (3, 0));
            assert_eq!(utf16_position_to_byte_offset(&doc, 2, 0), Some(line2_off));
            assert_eq!(utf16_position_to_byte_offset(&doc, 3, 0), Some(line3_off));
        }
    }

    #[test]
    fn test_lsp_conditional_did_close_clean_dirty_rejected_and_bounded_overflow() {
        let small_cfg = LspConfig {
            max_input_bytes: 32,
            ..LspConfig::default()
        };

        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        // (a) Clean open -> didOpen publishes `[]`, didClose must NOT emit `publishDiagnostics([])`
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///clean.json","languageId":"json","version":1,"text":"{\"a\":1}"}}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///clean.json"}}}"#,
        ));
        // Closing an unopened clean URI must also emit nothing
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///never_opened.json"}}}"#,
        ));

        // (b) Dirty open -> didOpen publishes 1 diag, didClose MUST emit `publishDiagnostics([])`
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///dirty.json","languageId":"json","version":1,"text":"{\"a\":1,}"}}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///dirty.json"}}}"#,
        ));
        // Duplicate didClose after clearing must emit nothing
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///dirty.json"}}}"#,
        ));

        // (c) Rejected/oversized didOpen (> 32 bytes) -> emits error diag without entering `documents`,
        // followed by didClose -> MUST emit `publishDiagnostics([])`
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///oversized.json","languageId":"json","version":1,"text":"{\"key_exceeding_thirty_two_bytes\": 12345}"}}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///oversized.json"}}}"#,
        ));

        // (c2) Valid didOpen followed by oversized didChange -> evicts doc and emits error diag,
        // followed by didClose -> MUST emit `publishDiagnostics([])`
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///grew.json","languageId":"json","version":1,"text":"{\"a\":1}"}}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///grew.json","version":2},"contentChanges":[{"text":"{\"key_exceeding_thirty_two_bytes\": 12345}"}]}}"#,
        ));
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///grew.json"}}}"#,
        ));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop(&mut reader, &mut writer, small_cfg.clone()).unwrap();

        let frames = read_all_frames(&writer);
        // Expected frames:
        // 0: initialize
        // 1: clean.json didOpen ([])
        // 2: dirty.json didOpen ([1 err])
        // 3: dirty.json didClose ([])
        // 4: oversized.json didOpen ([1 err])
        // 5: oversized.json didClose ([])
        // 6: grew.json didOpen ([])
        // 7: grew.json didChange ([1 err])
        // 8: grew.json didClose ([])
        assert_eq!(frames.len(), 9);

        let uri_and_count = |idx: usize| -> (String, usize) {
            let p = frames[idx].get_field("params").unwrap();
            let u = p.get_field("uri").and_then(|v| v.as_str()).unwrap();
            let d = p
                .get_field("diagnostics")
                .and_then(|v| v.as_array())
                .unwrap();
            (u.to_string(), d.len())
        };
        assert_eq!(uri_and_count(1), ("file:///clean.json".to_string(), 0));
        assert_eq!(uri_and_count(2), ("file:///dirty.json".to_string(), 1));
        assert_eq!(uri_and_count(3), ("file:///dirty.json".to_string(), 0));
        assert_eq!(uri_and_count(4), ("file:///oversized.json".to_string(), 1));
        assert_eq!(uri_and_count(5), ("file:///oversized.json".to_string(), 0));
        assert_eq!(uri_and_count(6), ("file:///grew.json".to_string(), 0));
        assert_eq!(uri_and_count(7), ("file:///grew.json".to_string(), 1));
        assert_eq!(uri_and_count(8), ("file:///grew.json".to_string(), 0));

        // Verify `rejected_dirty_uris` is strictly capped at `MAX_OPEN_DOCUMENTS` (1,024)
        let mut overflow_stream = String::new();
        overflow_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        for i in 0..(MAX_OPEN_DOCUMENTS + 10) {
            overflow_stream.push_str(&frame_msg(&format!(
                r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///rej_{}.json","languageId":"json","version":1,"text":"{{\"key_exceeding_thirty_two_bytes\": 12345}}"}}}}}}"#,
                i
            )));
        }
        let mut ov_reader = Cursor::new(overflow_stream.into_bytes());
        let mut ov_writer = Vec::new();
        let mut ov_state = ServerState::new();
        let mut ov_scratch = LspScratch::new();
        let _ = run_server_loop_with_state(
            &mut ov_reader,
            &mut ov_writer,
            small_cfg.clone(),
            &mut ov_state,
            &mut ov_scratch,
        )
        .unwrap();
        assert_eq!(ov_state.rejected_dirty_uris.len(), MAX_OPEN_DOCUMENTS);
        assert!(ov_state.rejected_dirty_uris_overflowed);

        // Closing any of those rejected URIs (even one evicted from the 1,024 set) still clears diagnostics,
        // while a known clean open document still skips `publishDiagnostics([])`.
        let mut follow_stream = String::new();
        follow_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///still_clean.json","languageId":"json","version":1,"text":"{\"a\":1}"}}}"#,
        ));
        follow_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///still_clean.json"}}}"#,
        ));
        follow_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///rej_0.json"}}}"#,
        ));
        let mut f_reader = Cursor::new(follow_stream.into_bytes());
        let mut f_writer = Vec::new();
        let _ = run_server_loop_with_state(
            &mut f_reader,
            &mut f_writer,
            small_cfg,
            &mut ov_state,
            &mut ov_scratch,
        )
        .unwrap();
        let f_frames = read_all_frames(&f_writer);
        // Frame 0: still_clean.json didOpen ([]); still_clean.json didClose skipped; Frame 1: rej_0.json didClose ([])
        assert_eq!(f_frames.len(), 2);
        assert_eq!(
            f_frames[1]
                .get_field("params")
                .and_then(|p| p.get_field("uri"))
                .and_then(|v| v.as_str()),
            Some("file:///rej_0.json")
        );
    }

    #[test]
    fn test_lsp_scratch_pooling_4mib_shrink_warm_reuse_and_eof_dos() {
        // 1. Early EOF DoS safety: untrusted large Content-Length must never pre-allocate blindly
        let claimed_80mb = "Content-Length: 80000000\r\n\r\n{\"short\":1}";
        let mut cold_frame = Vec::new();
        let mut hdr_line = Vec::new();
        let mut cold_reader = Cursor::new(claimed_80mb.as_bytes());
        let eof_err = read_lsp_frame_into(
            &mut cold_reader,
            DEFAULT_MAX_OUTPUT_BYTES,
            &mut cold_frame,
            &mut hdr_line,
        )
        .unwrap_err();
        assert_eq!(eof_err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(
            cold_frame.capacity() <= MAX_FRAME_PREALLOC_BYTES * 2,
            "Cold frame_buf capacity ({}) must be bounded <= 128 KiB on early EOF",
            cold_frame.capacity()
        );

        // Warm `frame_buf` (256 KiB) must not grow at all on early EOF with huge Content-Length
        let mut warm_frame = Vec::with_capacity(SCRATCH_SHRINK_TARGET_CAPACITY);
        let warm_cap_before = warm_frame.capacity();
        let mut warm_reader = Cursor::new(claimed_80mb.as_bytes());
        let warm_err = read_lsp_frame_into(
            &mut warm_reader,
            DEFAULT_MAX_OUTPUT_BYTES,
            &mut warm_frame,
            &mut hdr_line,
        )
        .unwrap_err();
        assert_eq!(warm_err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(warm_frame.capacity(), warm_cap_before);

        // 2. Warm <= 4 MiB turn retains scratch capacities across turns
        let mut med_doc = String::from("{");
        for i in 0..2_500 {
            if i > 0 {
                med_doc.push(',');
            }
            med_doc.push_str(&format!("\"k{:05}\":{}", i, i));
        }
        med_doc.push('}');
        let mut esc_med = String::new();
        escape_json_string(&med_doc, &mut esc_med);

        let mut warm_stream = String::new();
        warm_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        warm_stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///med.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            esc_med
        )));
        warm_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///med.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));

        let mut state = ServerState::new();
        let mut scratch = LspScratch::new();
        let mut w_reader = Cursor::new(warm_stream.into_bytes());
        let mut w_writer = Vec::new();
        let _ = run_server_loop_with_state(
            &mut w_reader,
            &mut w_writer,
            LspConfig::default(),
            &mut state,
            &mut scratch,
        )
        .unwrap();
        assert!(scratch.frame_buf.capacity() >= med_doc.len());
        assert!(scratch.frame_buf.capacity() <= MAX_RETAINED_SCRATCH_CAPACITY);
        assert!(scratch.fmt_buf.capacity() >= med_doc.len());
        assert!(scratch.resp_buf.capacity() >= med_doc.len());

        // 3. > 4 MiB turn shrinks `frame_buf`, `fmt_buf`, and `resp_buf` back to ~256 KiB (`<= 4 MiB`)
        let val_chunk = "x".repeat(1000);
        let mut big_doc = String::with_capacity(4_400_000);
        big_doc.push('{');
        for i in 0..4_250 {
            if i > 0 {
                big_doc.push(',');
            }
            big_doc.push_str(&format!("\"k{:05}\":\"{}\"", i, val_chunk));
        }
        big_doc.push('}');
        assert!(big_doc.len() > MAX_RETAINED_SCRATCH_CAPACITY);

        let mut esc_big = String::with_capacity(big_doc.len() + 32_768);
        escape_json_string(&big_doc, &mut esc_big);

        let mut big_stream = String::with_capacity(esc_big.len() + 512);
        big_stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///big.json","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            esc_big
        )));
        big_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///big.json"},"options":{"tabSize":2,"insertSpaces":true}}}"#,
        ));
        big_stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///big.json"}}}"#,
        ));

        let mut b_reader = Cursor::new(big_stream.into_bytes());
        let mut b_writer = Vec::new();
        let _ = run_server_loop_with_state(
            &mut b_reader,
            &mut b_writer,
            LspConfig::default(),
            &mut state,
            &mut scratch,
        )
        .unwrap();

        for (name, cap) in [
            ("frame_buf", scratch.frame_buf.capacity()),
            ("fmt_buf", scratch.fmt_buf.capacity()),
            ("resp_buf", scratch.resp_buf.capacity()),
        ] {
            assert!(
                (SCRATCH_SHRINK_TARGET_CAPACITY..=MAX_RETAINED_SCRATCH_CAPACITY).contains(&cap),
                "{} capacity ({}) must shrink into [256 KiB, 4 MiB] after > 4 MiB turn",
                name,
                cap
            );
        }

        // Verify the > 4 MiB formatting response is valid framed JSON-RPC
        let mut cursor = Cursor::new(b_writer.as_slice());
        let diag_frame = read_lsp_frame(&mut cursor, DEFAULT_MAX_OUTPUT_BYTES)
            .unwrap()
            .unwrap();
        assert!(parse_rpc_value(&diag_frame).is_some());
        let fmt_frame = read_lsp_frame(&mut cursor, DEFAULT_MAX_OUTPUT_BYTES)
            .unwrap()
            .unwrap();
        let fmt_rpc = parse_rpc_value(&fmt_frame).unwrap();
        let new_text = fmt_rpc
            .get_field("result")
            .and_then(|r| r.as_array())
            .and_then(|a| a.first())
            .and_then(|e| e.get_field("newText"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(new_text.starts_with("{\n  \"k00000\": \""));
        assert!(read_lsp_frame(&mut cursor, DEFAULT_MAX_OUTPUT_BYTES)
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_rpc_parse_string_surrogates_escapes_utf8_and_edit_slack() {
        // 1. Valid escapes, BMP `\uXXXX`, astral surrogate pairs, and > 4 KiB escaped strings
        let valid_json =
            br#"{"s":"\"\\\/\b\f\n\r\t\u0000\u00e9\uD83D\uDE80\uD800\uDC00\uDBFF\uDFFF"}"#;
        let parsed = parse_rpc_value(valid_json).unwrap();
        assert_eq!(
            parsed.get_field("s").and_then(|v| v.as_str()),
            Some("\"\\/\u{0008}\u{000C}\n\r\t\0é🚀\u{10000}\u{10FFFF}")
        );

        let long_payload = "\\n🚀\\\"ok\\\"".repeat(700); // > 4 KiB raw escaped slice
        let long_json = format!("{{\"long\":\"{}\"}}", long_payload);
        let parsed_long = parse_rpc_value(long_json.as_bytes()).unwrap();
        assert_eq!(
            parsed_long.get_field("long").and_then(|v| v.as_str()),
            Some(("\n🚀\"ok\"".repeat(700)).as_str())
        );

        // 2. Reject raw control bytes < 0x20 both before and after escapes
        for ctrl in 0x00u8..=0x1Fu8 {
            let mut raw_before = Vec::from(&b"{\"k\":\""[..]);
            raw_before.push(ctrl);
            raw_before.extend_from_slice(b"\"}");
            assert!(parse_rpc_value(&raw_before).is_none());

            let mut raw_after = Vec::from(&b"{\"k\":\"\\n"[..]);
            raw_after.push(ctrl);
            raw_after.extend_from_slice(b"\"}");
            assert!(parse_rpc_value(&raw_after).is_none());
        }

        // 3. Reject invalid escapes, lone surrogates, and invalid UTF-8 (including split across escapes)
        let bad_inputs: &[&[u8]] = &[
            br#"{"k":"\x41"}"#,
            br#"{"k":"\a"}"#,
            br#"{"k":"\'"}"#,
            br#"{"k":"\u123G"}"#,
            br#"{"k":"\u12"}"#,
            br#"{"k":"\uD800"}"#,
            br#"{"k":"\uD800x"}"#,
            br#"{"k":"\uD800\n"}"#,
            br#"{"k":"\uD800\u0041"}"#,
            br#"{"k":"\uD800\uD800"}"#,
            br#"{"k":"\uDC00"}"#,
            br#"{"k":"\uDFFF"}"#,
            b"{\"k\":\"\x80\"}",
            b"{\"k\":\"\xC3\\n\"}",
            b"{\"k\":\"\xC3\\u0083\"}",
            b"{\"k\":\"\\n\x80\"}",
            b"{\"k\":\"\xC0\x80\"}",
        ];
        for bad in bad_inputs {
            assert!(
                parse_rpc_value(bad).is_none(),
                "Expected None for malformed input {:?}",
                bad
            );
        }

        // 4. Verify `escape_json_bytes` matches `escape_json_string` across all control bytes, quotes, and UTF-8
        let mut sample = String::from("plain \"quote\" \\slash\\ 🚀é");
        for c in 0x00u8..=0x1Fu8 {
            sample.push(c as char);
        }
        let mut expected_esc = String::new();
        escape_json_string(&sample, &mut expected_esc);
        let mut actual_esc = Vec::new();
        escape_json_bytes(sample.as_bytes(), &mut actual_esc);
        assert_eq!(actual_esc.as_slice(), expected_esc.as_bytes());

        // 5. Verify `didOpen` moves `String` with bounded edit slack (`min(len/16, 64 KiB)`)
        //    keep `total_open_bytes` exact, and splice incremental `didChange` without reallocating
        let mut doc_body = String::from("{\n");
        for i in 0..1_000 {
            if i > 0 {
                doc_body.push_str(",\n");
            }
            doc_body.push_str(&format!("  \"field_{:04}\": {}", i, i));
        }
        doc_body.push_str("\n}\n");
        let mut esc_doc = String::new();
        escape_json_string(&doc_body, &mut esc_doc);

        let uri = "file:///slack.json";
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            uri, esc_doc
        )));

        let mut state = ServerState::new();
        let mut scratch = LspScratch::new();
        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop_with_state(
            &mut reader,
            &mut writer,
            LspConfig::default(),
            &mut state,
            &mut scratch,
        )
        .unwrap();

        let stored = state.documents.get(uri).unwrap();
        let expected_slack = (doc_body.len() / 16).min(MAX_EDIT_SLACK_BYTES);
        assert_eq!(stored.text.len(), doc_body.len());
        assert_eq!(state.total_open_bytes, uri.len() + doc_body.len());
        assert!(stored.text.capacity() >= stored.text.len() + expected_slack);
        let ptr_before = stored.text.as_ptr();
        let cap_before = stored.text.capacity();

        // Incremental splice (`0` -> `12345` on line 1) reuses reserved slack with zero reallocation
        let inc_frame = frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":2}},"contentChanges":[{{"range":{{"start":{{"line":1,"character":16}},"end":{{"line":1,"character":17}}}},"text":"12345"}}]}}}}"#,
            uri
        ));
        let mut reader2 = Cursor::new(inc_frame.into_bytes());
        let _ = run_server_loop_with_state(
            &mut reader2,
            &mut writer,
            LspConfig::default(),
            &mut state,
            &mut scratch,
        )
        .unwrap();

        let stored_after = state.documents.get(uri).unwrap();
        assert_eq!(stored_after.text.len(), doc_body.len() + 4);
        assert_eq!(state.total_open_bytes, uri.len() + doc_body.len() + 4);
        assert_eq!(stored_after.text.as_ptr(), ptr_before);
        assert_eq!(stored_after.text.capacity(), cap_before);
    }

    #[test]
    fn test_pentest_unicode_escape_inflation_uri_shrink_and_bulk_delete_capacity_clamp() {
        // PoC (a): `\u0061` 6x raw-to-decoded string inflation + trailing frame whitespace
        // must clamp both `uri.capacity()` and `doc.text.capacity()` (and `rejected_dirty_uris` keys).
        let inflated_uri_raw = format!("file:///{}.json", "\\u0061".repeat(400)); // ~2.4 KiB raw -> 413B URI
        let expected_uri = format!("file:///{}.json", "a".repeat(400));

        // Document `{"aaaa...": 1}` encoded via `\u0061` inside JSON-RPC `"text"` string (`\\u0061`)
        let inner_doc_escaped = format!("{{\\\"{}\\\":1}}", "\\\\u0061".repeat(4_000));
        let raw_json_body = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\",\"languageId\":\"{}\",\"version\":1,\"text\":\"{}\"}}}}}}{}",
            inflated_uri_raw,
            "\\u006a".repeat(900), // 5.4 KiB field preceding body
            inner_doc_escaped,
            " ".repeat(128 * 1024), // 128 KiB trailing frame whitespace
        );

        let mut state = ServerState::new();
        let mut scratch = LspScratch::new();
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.push_str(&frame_msg(&raw_json_body));

        let mut reader = Cursor::new(stream.into_bytes());
        let mut writer = Vec::new();
        let _ = run_server_loop_with_state(
            &mut reader,
            &mut writer,
            LspConfig::default(),
            &mut state,
            &mut scratch,
        )
        .unwrap();

        let (stored_uri_key, stored_doc) = state.documents.get_key_value(&expected_uri).unwrap();
        assert!(
            stored_uri_key.capacity() <= stored_uri_key.len() + MAX_URI_SPARE_CAPACITY,
            "Stored URI capacity ({}) must be clamped <= len ({}) + 64",
            stored_uri_key.capacity(),
            stored_uri_key.len()
        );
        let slack = (stored_doc.text.len() / 16).min(MAX_EDIT_SLACK_BYTES);
        let max_excess = (slack * 2).max(256);
        assert!(
            stored_doc.text.capacity() <= stored_doc.text.len() + max_excess,
            "Stored doc capacity ({}) must be clamped <= len ({}) + max_excess ({})",
            stored_doc.text.capacity(),
            stored_doc.text.len(),
            max_excess
        );

        // Rejected oversized `didOpen` with `\u0061`-inflated URI also shrinks key in `rejected_dirty_uris`
        let rej_uri_raw = format!("file:///rej_{}.json", "\\u0061".repeat(300));
        let expected_rej_uri = format!("file:///rej_{}.json", "a".repeat(300));
        let small_cfg = LspConfig {
            max_input_bytes: 16,
            ..LspConfig::default()
        };
        let rej_frame = frame_msg(&format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"{}\",\"languageId\":\"json\",\"version\":1,\"text\":\"{{\\\"exceeds_sixteen_bytes\\\":12345}}\"}}}}}}",
            rej_uri_raw
        ));
        let mut rej_reader = Cursor::new(rej_frame.into_bytes());
        let _ = run_server_loop_with_state(
            &mut rej_reader,
            &mut writer,
            small_cfg,
            &mut state,
            &mut scratch,
        )
        .unwrap();
        let rej_stored = state.rejected_dirty_uris.get(&expected_rej_uri).unwrap();
        assert!(rej_stored.capacity() <= rej_stored.len() + MAX_URI_SPARE_CAPACITY);

        // PoC (b): `didOpen` large payload (~1.5 MiB) followed by incremental `didChange` shrinking
        // to `"{}"` (2 bytes) immediately reclaims excess `doc.text.capacity()`.
        let mut large_lines = String::with_capacity(1_600_000);
        large_lines.push_str("{\n");
        let line_val = "v".repeat(500);
        let num_entries = 3_000usize;
        for i in 0..num_entries {
            if i > 0 {
                large_lines.push_str(",\n");
            }
            large_lines.push_str(&format!("  \"k{:05}\": \"{}\"", i, line_val));
        }
        large_lines.push_str("\n}");
        assert!(large_lines.len() > 1_500_000);

        let (end_line, end_col) = end_position_utf16(&large_lines);
        let mut esc_large = String::with_capacity(large_lines.len() + 32_768);
        escape_json_string(&large_lines, &mut esc_large);

        let shrink_uri = "file:///bulk_delete.json";
        let mut bulk_stream = String::new();
        bulk_stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            shrink_uri, esc_large
        )));
        bulk_stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":"{}","version":2}},"contentChanges":[{{"range":{{"start":{{"line":0,"character":0}},"end":{{"line":{},"character":{}}}}},"text":"{{}}"}}]}}}}"#,
            shrink_uri, end_line, end_col
        )));

        let mut b_reader = Cursor::new(bulk_stream.into_bytes());
        let _ = run_server_loop_with_state(
            &mut b_reader,
            &mut writer,
            LspConfig::default(),
            &mut state,
            &mut scratch,
        )
        .unwrap();

        let shrunk_doc = state.documents.get(shrink_uri).unwrap();
        assert_eq!(shrunk_doc.text, "{}");
        assert!(
            shrunk_doc.text.capacity() <= 2 + 256,
            "Incremental bulk delete must immediately reclaim 1.5 MiB capacity (got {})",
            shrunk_doc.text.capacity()
        );

        // Advisory F-fc5b5e88 & F-b36f8b39: for `needed` in `(2 MiB, 4 MiB]`, `prepare_pooled_resp_buf`
        // caps capacity right at `MAX_RETAINED_SCRATCH_CAPACITY` (`4 MiB`) across cold (`0`, `256 KiB`),
        // `<= 2 MiB`, and `(2 MiB, 4 MiB)` initial capacities so >25% escape expansion (e.g. 2.4 MiB -> 3.4 MiB)
        // never overflows `needed` into a ~6 MiB Vec doubling + 256 KiB shrink thrash cycle.
        for init_cap in [
            0usize,
            SCRATCH_SHRINK_TARGET_CAPACITY,
            1_500_000,
            MAX_RETAINED_SCRATCH_CAPACITY / 2,
            2_600_000,
        ] {
            for target_needed in [
                (MAX_RETAINED_SCRATCH_CAPACITY / 2) + 1,
                3_000_000,
                MAX_RETAINED_SCRATCH_CAPACITY,
            ] {
                let mut pooled_resp = Vec::with_capacity(init_cap);
                prepare_pooled_resp_buf(&mut pooled_resp, target_needed);
                assert_eq!(
                    pooled_resp.capacity(),
                    MAX_RETAINED_SCRATCH_CAPACITY,
                    "init_cap={} target_needed={} must reserve exact 4 MiB pool ceiling",
                    init_cap,
                    target_needed
                );
            }
        }
    }

    #[test]
    fn compute_lsp_max_output_bytes_clamps_to_bounds() {
        const MIN_OUT: usize = 64 * 1024;
        const CASES: &[(usize, usize)] = &[
            (0, MIN_OUT),
            (1024, MIN_OUT),
            (10 * 1024 * 1024, 40 * 1024 * 1024),
            (64 * 1024 * 1024, DEFAULT_MAX_OUTPUT_BYTES),
            (64 * 1024 * 1024 + 1, DEFAULT_MAX_OUTPUT_BYTES),
            (104_857_599, DEFAULT_MAX_OUTPUT_BYTES),
            (DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES),
            (usize::MAX, DEFAULT_MAX_OUTPUT_BYTES),
        ];

        let mut prev = 0usize;
        for &(input_cap, expected) in CASES {
            let actual = compute_lsp_max_output_bytes(input_cap);
            assert_eq!(actual, expected, "input_cap={}", input_cap);
            assert!(actual >= MIN_OUT, "input_cap={} below 64 KiB", input_cap);
            assert!(
                actual <= DEFAULT_MAX_OUTPUT_BYTES,
                "input_cap={} exceeded 256 MiB",
                input_cap
            );
            assert!(actual >= prev, "input_cap={} broke monotonicity", input_cap);
            prev = actual;
        }
    }

    #[test]
    fn prepare_pooled_fmt_buf_prewarms_and_retains_without_thrash() {
        // Direct unit checks for `prepare_pooled_fmt_buf` bounds, minify bypass, and `max_out < 4 MiB`.
        let len_in_window = 2_000_000usize; // est = 2_500_016 in (2 MiB, 4 MiB]
        for init_cap in [
            0usize,
            SCRATCH_SHRINK_TARGET_CAPACITY,
            1_500_000,
            MAX_RETAINED_SCRATCH_CAPACITY / 2,
            2_600_000,
        ] {
            let mut buf = Vec::with_capacity(init_cap);
            prepare_pooled_fmt_buf(&mut buf, len_in_window, false, DEFAULT_MAX_OUTPUT_BYTES);
            assert_eq!(
                buf.capacity(),
                MAX_RETAINED_SCRATCH_CAPACITY,
                "init_cap={} must reserve exact 4 MiB pool ceiling",
                init_cap
            );
        }

        // Already at 4 MiB stays untouched.
        let mut warm = Vec::with_capacity(MAX_RETAINED_SCRATCH_CAPACITY);
        prepare_pooled_fmt_buf(&mut warm, len_in_window, false, DEFAULT_MAX_OUTPUT_BYTES);
        assert_eq!(warm.capacity(), MAX_RETAINED_SCRATCH_CAPACITY);

        // Respects `max_out < 4 MiB` (both inside and below the 2 MiB threshold).
        let mut capped = Vec::new();
        let sub_pool_max = 3_000_000usize;
        prepare_pooled_fmt_buf(&mut capped, len_in_window, false, sub_pool_max);
        assert_eq!(capped.capacity(), sub_pool_max);

        let mut capped_est = Vec::new();
        prepare_pooled_fmt_buf(&mut capped_est, 2_500_000, false, sub_pool_max);
        assert_eq!(capped_est.capacity(), sub_pool_max);

        let mut below_window = Vec::new();
        prepare_pooled_fmt_buf(&mut below_window, len_in_window, false, 2_000_000);
        assert_eq!(below_window.capacity(), 0);

        // Skips pre-warming when `minify == true` or `est <= 2 MiB`.
        let mut minified = Vec::new();
        prepare_pooled_fmt_buf(&mut minified, len_in_window, true, DEFAULT_MAX_OUTPUT_BYTES);
        assert_eq!(minified.capacity(), 0);

        let mut small = Vec::new();
        prepare_pooled_fmt_buf(&mut small, 1_000_000, false, DEFAULT_MAX_OUTPUT_BYTES);
        assert_eq!(small.capacity(), 0);

        // Build ~1.9 MiB minified JSON that expands to ~3.2 MiB when structurally pretty-printed (indent=2).
        let entry = r#""k00000":{"a":1,"b":2},"#;
        let repeats = 82_000usize;
        let mut valid_json = String::with_capacity(repeats * entry.len() + 64);
        valid_json.push('{');
        for i in 0..repeats {
            let mut key_buf = [0u8; 6];
            let mut n = i;
            for digit in key_buf.iter_mut().rev() {
                *digit = b'0' + (n % 10) as u8;
                n /= 10;
            }
            if i > 0 {
                valid_json.push(',');
            }
            valid_json.push('"');
            valid_json.push('k');
            valid_json.push_str(std::str::from_utf8(&key_buf).unwrap());
            valid_json.push_str(r#"":{"a":1,"b":2}"#);
        }
        valid_json.push('}');
        let valid_est = valid_json
            .len()
            .saturating_add(valid_json.len() / 4)
            .saturating_add(16);
        assert!(
            valid_est > MAX_RETAINED_SCRATCH_CAPACITY / 2
                && valid_est <= MAX_RETAINED_SCRATCH_CAPACITY,
            "valid_est={} must sit in (2 MiB, 4 MiB]",
            valid_est
        );

        let mut invalid_json = String::with_capacity(valid_json.len() + 1);
        invalid_json.push_str(&valid_json[..valid_json.len() - 1]);
        invalid_json.push_str(",}");

        // Confirm pretty output really exceeds `1.25x` estimate while fitting inside `4 MiB`.
        let mut pretty_probe = Vec::new();
        format_json_into_buf(
            valid_json.as_bytes(),
            &FormatOptions {
                minify: false,
                indent: 2,
                sort_keys: false,
                allow_comments: true,
                line_width: 0,
                fix: false,
            },
            DEFAULT_MAX_OUTPUT_BYTES,
            &mut pretty_probe,
        )
        .unwrap();
        assert!(
            pretty_probe.len() > valid_est && pretty_probe.len() <= MAX_RETAINED_SCRATCH_CAPACITY,
            "pretty len={} must be in (est={}, 4 MiB]",
            pretty_probe.len(),
            valid_est
        );

        let mut esc_valid = String::with_capacity(valid_json.len() + 500_000);
        escape_json_string(&valid_json, &mut esc_valid);
        let mut esc_invalid = String::with_capacity(invalid_json.len() + 500_000);
        escape_json_string(&invalid_json, &mut esc_invalid);

        let mut state = ServerState::new();
        let mut scratch = LspScratch::new();
        let mut writer = Vec::new();
        let cfg = LspConfig {
            line_width: 0,
            ..LspConfig::default()
        };

        let uri_valid = "file:///fmt_pool.json";
        let uri_invalid = "file:///fix_pool.json";

        // Turn 1: `didOpen` + `formatting` pre-warms `scratch.fmt_buf` to exact 4 MiB and retains it.
        let mut stream = String::new();
        stream.push_str(&frame_msg(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            uri_valid, esc_valid
        )));
        stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"{}"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
            uri_valid
        )));
        let mut reader = Cursor::new(stream.into_bytes());
        let _ = run_server_loop_with_state(
            &mut reader,
            &mut writer,
            cfg.clone(),
            &mut state,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(
            scratch.fmt_buf.capacity(),
            MAX_RETAINED_SCRATCH_CAPACITY,
            "formatting must pre-warm and retain exact 4 MiB fmt_buf capacity"
        );
        assert!(String::from_utf8_lossy(&writer).contains(r#""newText""#));

        // Turn 2: subsequent `formatting` keeps exact 4 MiB without shrinking to 256 KiB.
        writer.clear();
        let fmt_again = frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"{}"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
            uri_valid
        ));
        let mut reader2 = Cursor::new(fmt_again.into_bytes());
        let _ = run_server_loop_with_state(
            &mut reader2,
            &mut writer,
            cfg.clone(),
            &mut state,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(
            scratch.fmt_buf.capacity(),
            MAX_RETAINED_SCRATCH_CAPACITY,
            "repeated formatting must retain exact 4 MiB fmt_buf capacity"
        );
        assert!(String::from_utf8_lossy(&writer).contains(r#""newText""#));

        // Turn 3: cold scratch on `textDocument/codeAction` pre-warms and retains exact 4 MiB.
        let mut fix_scratch = LspScratch::new();
        writer.clear();
        let mut fix_stream = String::new();
        fix_stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","languageId":"json","version":1,"text":"{}"}}}}}}"#,
            uri_invalid, esc_invalid
        )));
        fix_stream.push_str(&frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"textDocument/codeAction","params":{{"textDocument":{{"uri":"{}"}},"range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":0}}}},"context":{{"diagnostics":[]}}}}}}"#,
            uri_invalid
        )));
        let mut fix_reader = Cursor::new(fix_stream.into_bytes());
        let _ = run_server_loop_with_state(
            &mut fix_reader,
            &mut writer,
            cfg,
            &mut state,
            &mut fix_scratch,
        )
        .unwrap();
        assert_eq!(
            fix_scratch.fmt_buf.capacity(),
            MAX_RETAINED_SCRATCH_CAPACITY,
            "codeAction must pre-warm and retain exact 4 MiB fmt_buf capacity"
        );
        assert!(String::from_utf8_lossy(&writer).contains(r#""newText""#));

        // Turn 4: `minify == true` skips 4 MiB pre-warming during `formatting`.
        let mut min_scratch = LspScratch::new();
        writer.clear();
        let min_cfg = LspConfig {
            minify: true,
            line_width: 0,
            ..LspConfig::default()
        };
        let min_fmt = frame_msg(&format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"textDocument/formatting","params":{{"textDocument":{{"uri":"{}"}},"options":{{"tabSize":2,"insertSpaces":true}}}}}}"#,
            uri_valid
        ));
        let mut min_reader = Cursor::new(min_fmt.into_bytes());
        let _ = run_server_loop_with_state(
            &mut min_reader,
            &mut writer,
            min_cfg,
            &mut state,
            &mut min_scratch,
        )
        .unwrap();
        assert!(
            min_scratch.fmt_buf.capacity() < MAX_RETAINED_SCRATCH_CAPACITY,
            "minify formatting must skip 4 MiB pre-warming (got {})",
            min_scratch.fmt_buf.capacity()
        );
    }
}
