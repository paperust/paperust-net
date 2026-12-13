//! `IppProto`: IPP and raster wire-format constants.
//!
//! Sources: RFC 8010 (encoding: tag tables 2/4/5/6), RFC 8011 (operation ids, job-state
//! 5.3.7, status codes Appendix B), CUPS `raster.h` / `raster-stream.c` (sync words, Apple
//! raster header, PWG page header layout).

// --- Delimiter tags (RFC 8010 Table 2) ---
pub const TAG_OPERATION_ATTRS: u8 = 0x01;
pub const TAG_JOB_ATTRS: u8 = 0x02;
pub const TAG_END_OF_ATTRS: u8 = 0x03;
pub const TAG_PRINTER_ATTRS: u8 = 0x04;
pub const TAG_UNSUPPORTED_ATTRS: u8 = 0x05;

// --- Value tags (RFC 8010 Tables 4/5/6) ---
pub const VTAG_INTEGER: u8 = 0x21;
pub const VTAG_BOOLEAN: u8 = 0x22;
pub const VTAG_ENUM: u8 = 0x23;
pub const VTAG_OCTET_STRING: u8 = 0x30;
pub const VTAG_DATE_TIME: u8 = 0x31;
/// 9 bytes: xres i32, yres i32, units i8 (3 = dpi).
pub const VTAG_RESOLUTION: u8 = 0x32;
pub const VTAG_RANGE_OF_INT: u8 = 0x33;
pub const VTAG_BEG_COLLECTION: u8 = 0x34;
pub const VTAG_END_COLLECTION: u8 = 0x37;
/// textWithoutLanguage.
pub const VTAG_TEXT: u8 = 0x41;
/// nameWithLanguage (bundled).
pub const VTAG_NAME_WITH_LANG: u8 = 0x36;
/// nameWithoutLanguage.
pub const VTAG_NAME: u8 = 0x42;
pub const VTAG_KEYWORD: u8 = 0x44;
pub const VTAG_URI: u8 = 0x45;
pub const VTAG_CHARSET: u8 = 0x47;
pub const VTAG_NATURAL_LANG: u8 = 0x48;
pub const VTAG_MIME_TYPE: u8 = 0x49;
pub const VTAG_MEMBER_NAME: u8 = 0x4A;

/// Resolution units value for dots-per-inch.
pub const RES_UNITS_DPI: u8 = 3;

// --- Operation ids (RFC 8011, operation table) ---
pub const OP_PRINT_JOB: u16 = 0x0002;
pub const OP_VALIDATE_JOB: u16 = 0x0004;
pub const OP_CANCEL_JOB: u16 = 0x0008;
pub const OP_GET_JOB_ATTRS: u16 = 0x0009;
pub const OP_GET_JOBS: u16 = 0x000A;
pub const OP_GET_PRINTER_ATTRS: u16 = 0x000B;

// --- Status codes (RFC 8011 Appendix B) ---
pub const STATUS_OK: u16 = 0x0000;
pub const STATUS_CLIENT_BAD_REQUEST: u16 = 0x0400;
pub const STATUS_CLIENT_NOT_FOUND: u16 = 0x0406;
pub const STATUS_CLIENT_ENTITY_TOO_LARGE: u16 = 0x0408;
pub const STATUS_CLIENT_FORMAT_NOT_SUPPORTED: u16 = 0x040A;
pub const STATUS_CLIENT_NOT_POSSIBLE: u16 = 0x0404;
pub const STATUS_CLIENT_ATTRIBUTES_NOT_SUPPORTED: u16 = 0x040B;
pub const STATUS_CLIENT_FORMAT_ERROR: u16 = 0x0411;
pub const STATUS_SERVER_INTERNAL_ERROR: u16 = 0x0500;
pub const STATUS_SERVER_OP_NOT_SUPPORTED: u16 = 0x0501;
pub const STATUS_SERVER_VERSION_NOT_SUPPORTED: u16 = 0x0503;

// --- Enum values (RFC 8011 5.3.7 / 5.4.11) ---
pub const JOB_STATE_PENDING: i32 = 3;
pub const JOB_STATE_PROCESSING: i32 = 5;
pub const JOB_STATE_CANCELED: i32 = 7;
pub const JOB_STATE_ABORTED: i32 = 8;
pub const JOB_STATE_COMPLETED: i32 = 9;
pub const PRINTER_STATE_IDLE: i32 = 3;
pub const PRINTER_STATE_PROCESSING: i32 = 4;

// --- Raster stream sync words (CUPS raster.h) ---
// Apple raster ("URF"): sync 'UNIR' + "AST\0" + u32 BE page count = 12 bytes, then per page a
// 32-byte header. PWG raster: sync "RaS2" once, then per page a 1796-byte big-endian
// serialization of cups_page_header_t.
/// `'UNIR'`.
pub const SYNC_APPLE: u32 = 0x554E_4952;
/// `'RaS2'`.
pub const SYNC_PWG: u32 = 0x5261_5332;

// Apple raster page header offsets (raster-stream.c cupsRasterReadHeader).
pub const URF_HDR_SIZE: usize = 32;
/// Bits per pixel (8 = gray, 24 = sRGB).
pub const URF_OFF_BPP: usize = 0;
/// 0=sGray, 1=sRGB, 4=DeviceGray, 5=RGB.
pub const URF_OFF_COLORSPACE: usize = 1;
pub const URF_OFF_DUPLEX: usize = 2;
pub const URF_OFF_QUALITY: usize = 3;
/// u32 BE, pixels.
pub const URF_OFF_WIDTH: usize = 12;
/// u32 BE, pixels.
pub const URF_OFF_HEIGHT: usize = 16;
/// u32 BE.
pub const URF_OFF_DPI: usize = 20;

// PWG raster page header offsets (cups_page_header_t serialized BE; strings first:
// MediaClass/MediaColor/MediaType/OutputType = 4 x 64 bytes).
pub const PWG_HDR_SIZE: usize = 1796;
pub const PWG_OFF_HW_RES_X: usize = 276;
pub const PWG_OFF_WIDTH: usize = 372;
pub const PWG_OFF_HEIGHT: usize = 376;
pub const PWG_OFF_BITS_PER_COLOR: usize = 384;
pub const PWG_OFF_BITS_PER_PIXEL: usize = 388;
pub const PWG_OFF_BYTES_PER_LINE: usize = 392;
/// 0 = chunked, 1 = planar.
pub const PWG_OFF_COLOR_ORDER: usize = 396;
pub const PWG_OFF_COLOR_SPACE: usize = 400;
pub const PWG_OFF_NUM_COLORS: usize = 420;

// cups_cspace_t values we accept (CUPS raster.h).
/// DeviceGray.
pub const CSPACE_W: u32 = 0;
pub const CSPACE_RGB: u32 = 1;
/// sGray.
pub const CSPACE_SW: u32 = 18;
pub const CSPACE_SRGB: u32 = 19;
