//! The bounded frame protocol between the confined renderer and root.
//!
//! One length-prefixed payload per expected file, in spec order. No
//! child-controlled names, paths, ownership or metadata cross this boundary:
//! root chooses every destination before it reads a byte, and a payload length
//! identifies a position, never a name.

use std::io::{self, Read, Write};

/// Bytes in a frame's length prefix, big-endian.
pub const LENGTH_PREFIX_BYTES: usize = 8;

/// Largest single payload.
pub const MAX_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Largest total of all payloads in one stream.
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Writes exactly `expected` payloads and nothing else.
pub struct FrameWriter<W: Write> {
    inner: W,
    expected: usize,
    written: usize,
    total: u64,
}

impl<W: Write> FrameWriter<W> {
    /// A writer for a stream that will carry `expected` payloads.
    pub fn new(inner: W, expected: usize) -> Self {
        Self { inner, expected, written: 0, total: 0 }
    }

    /// Write one payload. A zero-length payload is allowed.
    pub fn write_payload(&mut self, payload: &[u8]) -> io::Result<()> {
        let _ = payload;
        unimplemented!("slice not implemented yet")
    }

    /// Finish the stream. Writing fewer or more payloads than announced is an
    /// error, and the inner writer is only returned on success.
    pub fn finish(self) -> io::Result<W> {
        unimplemented!("slice not implemented yet")
    }
}

/// Reads exactly `expected` payloads and then requires end of stream.
pub struct FrameReader<R: Read> {
    inner: R,
    expected: usize,
    read: usize,
    total: u64,
}

impl<R: Read> FrameReader<R> {
    /// A reader for a stream that must carry `expected` payloads.
    pub fn new(inner: R, expected: usize) -> Self {
        Self { inner, expected, read: 0, total: 0 }
    }

    /// Read the next payload. The aggregate and per-payload limits are checked
    /// before any allocation, and reading past the announced count is an error.
    pub fn read_payload(&mut self) -> io::Result<Vec<u8>> {
        unimplemented!("slice not implemented yet")
    }

    /// Require end of stream. A trailing byte is an error.
    pub fn expect_end(&mut self) -> io::Result<()> {
        unimplemented!("slice not implemented yet")
    }
}
