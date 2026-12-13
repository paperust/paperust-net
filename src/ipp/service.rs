//! `IppPrintService`: the IPP printer object. It advertises the printer capabilities and
//! handles the operations, without a transport. Document data streams through
//! `RasterDecoder -> PageScaler -> ScaledPageSink`. The advertised 300 dpi is a client hint:
//! the decoder accepts any page resolution and the scaler maps the page onto the panel.

use super::parser::Request;
use super::proto::*;
use super::raster::{DecodeResult, RasterDecoder};
use super::scaler::{PageScaler, ScaledPageSink};
use super::transport::{BodyReader, Transport};
use super::until_nul;
use super::writer::Writer;

const ADVERTISED_DPI: i32 = 300;
// PWG media sizes in hundredths of millimetres (media-size collections).
const A5_X: i32 = 14800;
const A5_Y: i32 = 21000;
const LETTER_X: i32 = 21590;
const LETTER_Y: i32 = 27940;
/// The job uri buffer (`char[112]`); a longer uri is cut as `snprintf` cuts it.
const JOB_URI_CAP: usize = 112;

/// `IppServiceConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub printer_name: String,
    pub make_and_model: String,
    pub printer_uri: String,
    pub uuid_uri: String,
    pub more_info_url: String,
    pub max_job_bytes: u32,
    /// Pages decoded per job; the rest are drained.
    pub max_pages: u32,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            printer_name: "PapyriX".to_string(),
            make_and_model: "PapyriX E-Reader Printer".to_string(),
            printer_uri: "ipp://192.168.4.1:631/ipp/print".to_string(),
            uuid_uri: "urn:uuid:8e7a24f2-1f0b-4c9e-9d3a-c0ffee000e01".to_string(),
            more_info_url: "http://192.168.4.1/".to_string(),
            max_job_bytes: 8 * 1024 * 1024,
            max_pages: 1,
        }
    }
}

/// `jobAttributesAccepted`: a job with ipp-attribute-fidelity=true must reject values outside
/// the supported set, and copies-supported is 1.
fn job_attributes_accepted(req: &Request) -> bool {
    // copies is -1 when omitted; the parser rejects every nonpositive wire value.
    !req.attribute_fidelity || req.copies == -1 || req.copies == 1
}

/// `documentFormatAccepted`: the predicate of Print-Job and Validate-Job, matching
/// document-format-supported.
fn document_format_accepted(format: &[u8]) -> bool {
    // RFC 8011: mimeMediaType values compare case-insensitively.
    let format = until_nul(format);
    format.is_empty()
        || format.eq_ignore_ascii_case(b"image/urf")
        || format.eq_ignore_ascii_case(b"image/pwg-raster")
        || format.eq_ignore_ascii_case(b"application/octet-stream")
}

/// `<printer-uri>/job-<id>`, cut to the C++ buffer.
fn job_uri(printer_uri: &str, job_id: u32) -> Vec<u8> {
    let mut uri = until_nul(printer_uri.as_bytes()).to_vec();
    uri.extend_from_slice(format!("/job-{job_id}").as_bytes());
    uri.truncate(JOB_URI_CAP - 1);
    uri
}

/// `jobUriMatches`: the service addresses jobs as `<printer-uri>/job-<id>`.
fn job_uri_matches(printer_uri: &str, request_uri: &[u8], job_id: u32) -> bool {
    let request_uri = until_nul(request_uri);
    !request_uri.is_empty() && request_uri == job_uri(printer_uri, job_id).as_slice()
}

/// `IppPrintService`. It owns the page consumer; [`Service::consumer`] gives it back.
pub struct Service<S> {
    cfg: ServiceConfig,
    decoder: RasterDecoder<PageScaler<S>>,
    last_job_id: u32,
}

impl<S: ScaledPageSink> Service<S> {
    pub fn new(cfg: ServiceConfig, page_consumer: S, page_w: i32, page_h: i32) -> Self {
        Self { cfg, decoder: RasterDecoder::new(PageScaler::new(page_w, page_h, page_consumer)), last_job_id: 0 }
    }

    /// `jobsCompleted`.
    pub fn jobs_completed(&self) -> u32 {
        self.last_job_id
    }

    pub fn consumer(&self) -> &S {
        self.decoder.sink().consumer()
    }

    pub fn consumer_mut(&mut self) -> &mut S {
        self.decoder.sink_mut().consumer_mut()
    }

    /// `writeOperationGroup`.
    fn write_operation_group(w: &mut Writer<'_>) {
        w.begin_group(TAG_OPERATION_ATTRS);
        w.add_string(VTAG_CHARSET, b"attributes-charset", b"utf-8");
        w.add_string(VTAG_NATURAL_LANG, b"attributes-natural-language", b"en");
    }

    /// `writeJobAttributes`.
    fn write_job_attributes(&self, w: &mut Writer<'_>, job_id: u32, job_state: i32) {
        w.begin_group(TAG_JOB_ATTRS);
        // The job id travels as the C++ cast to int32_t does.
        w.add_integer(b"job-id", job_id as i32);
        w.add_string(VTAG_URI, b"job-uri", &job_uri(&self.cfg.printer_uri, job_id));
        w.add_enum(b"job-state", job_state, false);
        let reasons: &[u8] = if job_state == JOB_STATE_COMPLETED { b"job-completed-successfully" } else { b"none" };
        w.add_string(VTAG_KEYWORD, b"job-state-reasons", reasons);
    }

    /// `writePrinterAttributes`.
    fn write_printer_attributes(&self, w: &mut Writer<'_>, up_time_seconds: u32) {
        let cfg = &self.cfg;
        w.begin_group(TAG_PRINTER_ATTRS);

        w.add_string(VTAG_URI, b"printer-uri-supported", cfg.printer_uri.as_bytes());
        w.add_string(VTAG_KEYWORD, b"uri-security-supported", b"none");
        w.add_string(VTAG_KEYWORD, b"uri-authentication-supported", b"none");
        w.add_string(VTAG_NAME, b"printer-name", cfg.printer_name.as_bytes());
        w.add_string(VTAG_TEXT, b"printer-info", cfg.printer_name.as_bytes());
        w.add_string(VTAG_TEXT, b"printer-make-and-model", cfg.make_and_model.as_bytes());
        w.add_string(VTAG_TEXT, b"printer-location", b"");
        w.add_string(VTAG_URI, b"printer-uuid", cfg.uuid_uri.as_bytes());
        w.add_string(VTAG_URI, b"printer-more-info", cfg.more_info_url.as_bytes());

        w.add_enum(b"printer-state", PRINTER_STATE_IDLE, false);
        w.add_string(VTAG_KEYWORD, b"printer-state-reasons", b"none");
        w.add_boolean(b"printer-is-accepting-jobs", true);
        w.add_integer(b"queued-job-count", 0);
        // The uptime travels as the C++ cast to int32_t does.
        w.add_integer(b"printer-up-time", up_time_seconds as i32);

        w.add_string(VTAG_KEYWORD, b"ipp-versions-supported", b"1.1");
        w.add_string(VTAG_KEYWORD, b"", b"2.0");

        w.add_enum(b"operations-supported", i32::from(OP_PRINT_JOB), false);
        for op in [OP_VALIDATE_JOB, OP_CANCEL_JOB, OP_GET_JOB_ATTRS, OP_GET_JOBS, OP_GET_PRINTER_ATTRS] {
            w.add_enum(b"", i32::from(op), true);
        }

        w.add_string(VTAG_CHARSET, b"charset-configured", b"utf-8");
        w.add_string(VTAG_CHARSET, b"charset-supported", b"utf-8");
        w.add_string(VTAG_NATURAL_LANG, b"natural-language-configured", b"en");
        w.add_string(VTAG_NATURAL_LANG, b"generated-natural-language-supported", b"en");
        w.add_string(VTAG_KEYWORD, b"pdl-override-supported", b"attempted");
        w.add_string(VTAG_KEYWORD, b"compression-supported", b"none");

        // --- The negotiation core: raster only, gray only, one dpi, one copy ---
        w.add_string(VTAG_MIME_TYPE, b"document-format-default", b"image/urf");
        w.add_string(VTAG_MIME_TYPE, b"document-format-supported", b"image/urf");
        w.add_string(VTAG_MIME_TYPE, b"", b"image/pwg-raster");
        w.add_string(VTAG_MIME_TYPE, b"", b"application/octet-stream");
        w.add_string(VTAG_KEYWORD, b"print-color-mode-default", b"monochrome");
        w.add_string(VTAG_KEYWORD, b"print-color-mode-supported", b"monochrome");
        w.add_string(VTAG_KEYWORD, b"sides-default", b"one-sided");
        w.add_string(VTAG_KEYWORD, b"sides-supported", b"one-sided");
        w.add_integer(b"copies-default", 1);
        w.add_range(b"copies-supported", 1, 1);
        // 'none'
        w.add_enum(b"finishings-default", 3, false);
        w.add_enum(b"finishings-supported", 3, false);
        w.add_string(VTAG_KEYWORD, b"output-bin-default", b"face-up");
        w.add_string(VTAG_KEYWORD, b"output-bin-supported", b"face-up");
        // portrait
        w.add_enum(b"orientation-requested-default", 3, false);
        w.add_enum(b"orientation-requested-supported", 3, false);
        // normal
        w.add_enum(b"print-quality-default", 4, false);
        w.add_enum(b"print-quality-supported", 4, false);

        w.add_resolution(b"printer-resolution-default", ADVERTISED_DPI, false);
        w.add_resolution(b"printer-resolution-supported", ADVERTISED_DPI, false);

        // Job size ceiling, advertised (job-k-octets) and enforced (body cap). At most
        // u32::MAX / 1024, so it fits i32.
        w.add_range(b"job-k-octets-supported", 0, (cfg.max_job_bytes / 1024) as i32);

        // Media: A5 default (the closest standard size to the e-ink panel), Letter accepted
        // for convenience. Margins zero: we letterbox ourselves.
        w.add_string(VTAG_KEYWORD, b"media-default", b"iso_a5_148x210mm");
        w.add_string(VTAG_KEYWORD, b"media-supported", b"iso_a5_148x210mm");
        w.add_string(VTAG_KEYWORD, b"", b"na_letter_8.5x11in");
        w.add_string(VTAG_KEYWORD, b"media-ready", b"iso_a5_148x210mm");
        w.add_string(VTAG_KEYWORD, b"media-source-supported", b"auto");
        w.add_string(VTAG_KEYWORD, b"media-type-supported", b"stationery");
        w.add_integer(b"media-top-margin-supported", 0);
        w.add_integer(b"media-bottom-margin-supported", 0);
        w.add_integer(b"media-left-margin-supported", 0);
        w.add_integer(b"media-right-margin-supported", 0);

        w.begin_collection(b"media-size-supported");
        w.add_member_integer(b"x-dimension", A5_X);
        w.add_member_integer(b"y-dimension", A5_Y);
        w.end_collection();
        w.begin_collection(b"");
        w.add_member_integer(b"x-dimension", LETTER_X);
        w.add_member_integer(b"y-dimension", LETTER_Y);
        w.end_collection();

        w.begin_collection(b"media-col-default");
        w.begin_member_collection(b"media-size");
        w.add_member_integer(b"x-dimension", A5_X);
        w.add_member_integer(b"y-dimension", A5_Y);
        w.end_collection();
        w.add_member_integer(b"media-top-margin", 0);
        w.add_member_integer(b"media-bottom-margin", 0);
        w.add_member_integer(b"media-left-margin", 0);
        w.add_member_integer(b"media-right-margin", 0);
        w.add_member_string(VTAG_KEYWORD, b"media-source", b"auto");
        w.add_member_string(VTAG_KEYWORD, b"media-type", b"stationery");
        w.end_collection();

        // Raster capabilities: PWG 5102.4 attributes + Apple URF keyword set.
        w.add_string(VTAG_KEYWORD, b"pwg-raster-document-type-supported", b"sgray_8");
        w.add_resolution(b"pwg-raster-document-resolution-supported", ADVERTISED_DPI, false);
        w.add_string(VTAG_KEYWORD, b"pwg-raster-document-sheet-back", b"normal");

        w.add_string(VTAG_KEYWORD, b"urf-supported", b"V1.4");
        for keyword in [&b"W8"[..], b"SRGB24", b"CP1", b"RS300", b"DM1"] {
            w.add_string(VTAG_KEYWORD, b"", keyword);
        }
    }

    /// `runPrintJob`: checks the job, decodes the document and drains the rest of it.
    fn run_print_job<T: Transport>(&mut self, req: &Request, body: &mut BodyReader<'_, T>) -> u16 {
        // RFC 8011 precedence: an unsupported document format outranks job template errors,
        // and Validate-Job must see the same order.
        if !document_format_accepted(&req.document_format) {
            return STATUS_CLIENT_FORMAT_NOT_SUPPORTED;
        }
        if !job_attributes_accepted(req) {
            return STATUS_CLIENT_ATTRIBUTES_NOT_SUPPORTED;
        }

        // The transport cap carries headroom for the IPP attributes. The document itself gets
        // its own budget, so job-k-octets-supported holds exactly.
        let doc_start = body.bytes_consumed();
        // An omitted format resolves to the advertised URF default. Only an explicit
        // application/octet-stream auto-senses (RFC 8011).
        let format = until_nul(&req.document_format);
        let expected_sync = if format.eq_ignore_ascii_case(b"application/octet-stream") {
            0
        } else if format.eq_ignore_ascii_case(b"image/pwg-raster") {
            SYNC_PWG
        } else {
            SYNC_APPLE
        };
        let r = self.decoder.decode(body, self.cfg.max_pages, expected_sync);
        // Drain the rest of the document. This stops an over-cap job from returning
        // successful-ok. Malformed framing after a decoded page is a bad request.
        let drained = r != DecodeResult::TransportError && body.drain();
        if body.exceeded_cap() || body.bytes_consumed().wrapping_sub(doc_start) > u64::from(self.cfg.max_job_bytes) {
            return STATUS_CLIENT_ENTITY_TOO_LARGE;
        }
        if r == DecodeResult::Ok && !drained {
            return STATUS_CLIENT_BAD_REQUEST;
        }
        match r {
            DecodeResult::Ok => STATUS_OK,
            DecodeResult::TooWide | DecodeResult::FormatError => STATUS_CLIENT_FORMAT_ERROR,
            DecodeResult::SinkAbort => STATUS_SERVER_INTERNAL_ERROR,
            DecodeResult::TransportError => STATUS_CLIENT_BAD_REQUEST,
        }
    }

    /// `IppPrintService::handle`: handles one parsed request and encodes the response into
    /// `out`. Print-Job consumes the document data from `body`; `up_time_seconds` feeds the
    /// printer-up-time attribute. Returns the response length; zero means an encode overflow.
    pub fn handle<T: Transport>(
        &mut self,
        req: &Request,
        body: &mut BodyReader<'_, T>,
        out: &mut [u8],
        up_time_seconds: u32,
    ) -> usize {
        let mut w = Writer::new(out);
        let v_maj = req.ver_major;

        // We support IPP 1.1 and 2.0. Every unsupported major version, including 0.x, gets
        // version-not-supported with the closest supported version back (RFC 8011). A
        // supported major with an unknown minor is answered with that major's closest
        // supported minor.
        if !(1..=2).contains(&v_maj) {
            // Majors below 1 are nearest 1.1; above 2 are 2.0.
            let (major, minor) = if v_maj < 1 { (1, 1) } else { (2, 0) };
            w.begin(major, minor, STATUS_SERVER_VERSION_NOT_SUPPORTED, req.request_id);
            Self::write_operation_group(&mut w);
            w.end();
            return if w.overflow() { 0 } else { w.size() };
        }

        let r_maj = v_maj;
        let r_min = if v_maj == 1 { 1 } else { 0 };

        match req.operation_id {
            OP_GET_PRINTER_ATTRS => {
                w.begin(r_maj, r_min, STATUS_OK, req.request_id);
                Self::write_operation_group(&mut w);
                self.write_printer_attributes(&mut w, up_time_seconds);
            }

            OP_VALIDATE_JOB => {
                // RFC 8011: Validate-Job answers what an identical Print-Job would get.
                let status = if !document_format_accepted(&req.document_format) {
                    STATUS_CLIENT_FORMAT_NOT_SUPPORTED
                } else if !job_attributes_accepted(req) {
                    STATUS_CLIENT_ATTRIBUTES_NOT_SUPPORTED
                } else {
                    STATUS_OK
                };
                w.begin(r_maj, r_min, status, req.request_id);
                Self::write_operation_group(&mut w);
            }

            OP_PRINT_JOB => {
                let status = self.run_print_job(req, body);
                w.begin(r_maj, r_min, status, req.request_id);
                Self::write_operation_group(&mut w);
                if status == STATUS_OK {
                    // Commit only when the full response also encodes: encode with the
                    // tentative id first, then persist and notify.
                    self.write_job_attributes(&mut w, self.last_job_id.wrapping_add(1), JOB_STATE_COMPLETED);
                    w.end();
                    if w.overflow() {
                        return 0;
                    }
                    self.last_job_id = self.last_job_id.wrapping_add(1);
                    self.consumer_mut().on_job_accepted();
                    return w.size();
                }
            }

            OP_GET_JOBS => {
                // Synchronous printer: no queued jobs, ever. The default query asks for
                // not-completed jobs, and we hold none. A completed query returns the one
                // retained job.
                let which = until_nul(&req.which_jobs);
                if !which.is_empty() && which != b"completed" && which != b"not-completed" {
                    w.begin(r_maj, r_min, STATUS_CLIENT_ATTRIBUTES_NOT_SUPPORTED, req.request_id);
                    Self::write_operation_group(&mut w);
                    w.begin_group(TAG_UNSUPPORTED_ATTRS);
                    w.add_string(VTAG_KEYWORD, b"which-jobs", which);
                } else {
                    w.begin(r_maj, r_min, STATUS_OK, req.request_id);
                    Self::write_operation_group(&mut w);
                    if self.last_job_id > 0 && which == b"completed" {
                        self.write_job_attributes(&mut w, self.last_job_id, JOB_STATE_COMPLETED);
                    }
                }
            }

            OP_GET_JOB_ATTRS => {
                // An explicit job-uri must match the retained job. The missing-id shortcut
                // applies only when the client sent no uri at all.
                let uri_present = !until_nul(&req.job_uri).is_empty();
                let targets_retained = self.last_job_id > 0
                    && if uri_present {
                        job_uri_matches(&self.cfg.printer_uri, &req.job_uri, self.last_job_id)
                    } else {
                        req.job_id < 0 || req.job_id as u32 == self.last_job_id
                    };
                if targets_retained {
                    w.begin(r_maj, r_min, STATUS_OK, req.request_id);
                    Self::write_operation_group(&mut w);
                    self.write_job_attributes(&mut w, self.last_job_id, JOB_STATE_COMPLETED);
                } else {
                    w.begin(r_maj, r_min, STATUS_CLIENT_NOT_FOUND, req.request_id);
                    Self::write_operation_group(&mut w);
                }
            }

            OP_CANCEL_JOB => {
                // Jobs complete within the Print-Job request; nothing is cancellable. Unknown
                // id or uri -> not-found, the retained completed job -> not-possible. An
                // explicit job-uri must match; the job-id shortcut applies only without a uri.
                let uri_present = !until_nul(&req.job_uri).is_empty();
                // The omitted id (-1) compares as 0xFFFFFFFF, as the C++ cast does.
                let targets_retained = self.last_job_id > 0
                    && if uri_present {
                        job_uri_matches(&self.cfg.printer_uri, &req.job_uri, self.last_job_id)
                    } else {
                        req.job_id as u32 == self.last_job_id
                    };
                let status = if targets_retained { STATUS_CLIENT_NOT_POSSIBLE } else { STATUS_CLIENT_NOT_FOUND };
                w.begin(r_maj, r_min, status, req.request_id);
                Self::write_operation_group(&mut w);
            }

            _ => {
                w.begin(r_maj, r_min, STATUS_SERVER_OP_NOT_SUPPORTED, req.request_id);
                Self::write_operation_group(&mut w);
            }
        }

        w.end();
        if w.overflow() { 0 } else { w.size() }
    }
}
