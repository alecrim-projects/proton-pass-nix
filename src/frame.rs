//! The bounded frame protocol between the confined renderer and root.
//!
//! One length-prefixed payload per expected file, in spec order. No
//! child-controlled names, paths, ownership or metadata cross this boundary:
//! root chooses every destination before it reads a byte, and a payload length
//! identifies a position, never a name.
//!
//! Both ends account for the same two bounds, and both refuse before they
//! commit anything: the reader checks the per-payload and the aggregate limit
//! after it has the length prefix and before it allocates, and the writer
//! checks the same two limits before it writes the prefix. A refused payload
//! therefore leaves the stream exactly as it was.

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
    ///
    /// Every check runs before the first byte is written, so a refused payload
    /// leaves the stream untouched.
    pub fn write_payload(&mut self, payload: &[u8]) -> io::Result<()> {
        if self.written >= self.expected {
            return Err(protocol_error(
                io::ErrorKind::InvalidInput,
                "more payloads than announced",
            ));
        }
        let length = u64::try_from(payload.len()).map_err(|_| {
            protocol_error(io::ErrorKind::InvalidInput, "payload length does not fit the prefix")
        })?;
        if length > MAX_PAYLOAD_BYTES {
            return Err(protocol_error(
                io::ErrorKind::InvalidInput,
                "payload over the per-payload limit",
            ));
        }
        let total = self.total.checked_add(length).ok_or_else(|| {
            protocol_error(io::ErrorKind::InvalidInput, "payload total overflows the accounting")
        })?;
        if total > MAX_TOTAL_BYTES {
            return Err(protocol_error(
                io::ErrorKind::InvalidInput,
                "payload total over the aggregate limit",
            ));
        }

        self.inner.write_all(&length.to_be_bytes())?;
        self.inner.write_all(payload)?;
        self.written += 1;
        self.total = total;
        Ok(())
    }

    /// Finish the stream. Writing fewer or more payloads than announced is an
    /// error, and the inner writer is only returned on success.
    pub fn finish(self) -> io::Result<W> {
        if self.written != self.expected {
            return Err(protocol_error(
                io::ErrorKind::InvalidInput,
                "the payload count does not match the announced count",
            ));
        }
        let mut inner = self.inner;
        inner.flush()?;
        Ok(inner)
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
        if self.read >= self.expected {
            return Err(protocol_error(
                io::ErrorKind::InvalidInput,
                "more payloads requested than announced",
            ));
        }

        // A short prefix is an unexpected end of stream: `read_exact` already
        // retries an interruption and reports the truncation.
        let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
        self.inner.read_exact(&mut prefix)?;
        let length = u64::from_be_bytes(prefix);

        // Both bounds are settled from the prefix alone, before the payload is
        // allocated: an announced length is a claim, not an allocation.
        if length > MAX_PAYLOAD_BYTES {
            return Err(protocol_error(
                io::ErrorKind::InvalidData,
                "payload over the per-payload limit",
            ));
        }
        let total = self.total.checked_add(length).ok_or_else(|| {
            protocol_error(io::ErrorKind::InvalidData, "payload total overflows the accounting")
        })?;
        if total > MAX_TOTAL_BYTES {
            return Err(protocol_error(
                io::ErrorKind::InvalidData,
                "payload total over the aggregate limit",
            ));
        }
        let size = usize::try_from(length).map_err(|_| {
            protocol_error(io::ErrorKind::InvalidData, "payload length does not fit this platform")
        })?;

        let mut payload = vec![0u8; size];
        self.inner.read_exact(&mut payload)?;
        self.read += 1;
        self.total = total;
        Ok(payload)
    }

    /// Require end of stream. A trailing byte is an error.
    ///
    /// A stream that still owes an announced payload has not ended either, so
    /// this also refuses a stream that was not read to its announced count.
    pub fn expect_end(&mut self) -> io::Result<()> {
        if self.read != self.expected {
            return Err(protocol_error(
                io::ErrorKind::InvalidInput,
                "payloads remain unread",
            ));
        }
        let mut byte = [0u8; 1];
        loop {
            match self.inner.read(&mut byte) {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    return Err(protocol_error(
                        io::ErrorKind::InvalidData,
                        "trailing data after the last payload",
                    ))
                }
                // The contract of `Read` is to retry an interruption.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

/// A protocol refusal. The message is fixed: no value from the stream and no
/// value from the caller reaches it.
fn protocol_error(kind: io::ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that hands out at most `chunk` bytes per call, so every read
    /// in the protocol is a short one.
    struct ChunkedReader<'a> {
        data: &'a [u8],
        position: usize,
        chunk: usize,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let available = self.data.len() - self.position;
            let count = available.min(buffer.len()).min(self.chunk);
            buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
            self.position += count;
            Ok(count)
        }
    }

    /// A writer that accepts at most `chunk` bytes per call.
    struct ChunkedWriter {
        bytes: Vec<u8>,
        chunk: usize,
    }

    impl Write for ChunkedWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            let count = buffer.len().min(self.chunk);
            self.bytes.extend_from_slice(&buffer[..count]);
            Ok(count)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Serves one length prefix and then refuses to serve anything: a limit
    /// that was checked after an allocation would come back with this error
    /// instead of the protocol error.
    struct PrefixOnlyReader {
        prefix: [u8; LENGTH_PREFIX_BYTES],
        served: usize,
    }

    impl PrefixOnlyReader {
        fn new(length: u64) -> Self {
            Self { prefix: length.to_be_bytes(), served: 0 }
        }
    }

    impl Read for PrefixOnlyReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.served >= LENGTH_PREFIX_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "the payload must not be read",
                ));
            }
            let count = (LENGTH_PREFIX_BYTES - self.served).min(buffer.len());
            buffer[..count].copy_from_slice(&self.prefix[self.served..self.served + count]);
            self.served += count;
            Ok(count)
        }
    }

    /// Serves a queue of length prefixes, each followed by that many zero
    /// bytes, without ever holding a payload: a limit test needs no buffer of
    /// its own.
    struct ZeroStream {
        lengths: Vec<u64>,
        prefix: [u8; LENGTH_PREFIX_BYTES],
        prefix_position: usize,
        payload_remaining: u64,
        served: u64,
    }

    impl ZeroStream {
        fn new(lengths: &[u64]) -> Self {
            let mut stream = Self {
                lengths: lengths.to_vec(),
                prefix: [0u8; LENGTH_PREFIX_BYTES],
                prefix_position: LENGTH_PREFIX_BYTES,
                payload_remaining: 0,
                served: 0,
            };
            stream.advance();
            stream
        }

        fn advance(&mut self) {
            match self.lengths.first() {
                Some(length) => {
                    let length = *length;
                    self.lengths.remove(0);
                    self.prefix = length.to_be_bytes();
                    self.prefix_position = 0;
                    self.payload_remaining = length;
                }
                None => {
                    self.prefix_position = LENGTH_PREFIX_BYTES;
                    self.payload_remaining = 0;
                }
            }
        }
    }

    impl Read for ZeroStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if buffer.is_empty() {
                return Ok(0);
            }
            if self.prefix_position < LENGTH_PREFIX_BYTES {
                let count = (LENGTH_PREFIX_BYTES - self.prefix_position).min(buffer.len());
                buffer[..count]
                    .copy_from_slice(&self.prefix[self.prefix_position..self.prefix_position + count]);
                self.prefix_position += count;
                self.served += count as u64;
                return Ok(count);
            }
            if self.payload_remaining > 0 {
                let count = self.payload_remaining.min(buffer.len() as u64) as usize;
                for byte in &mut buffer[..count] {
                    *byte = 0;
                }
                self.payload_remaining -= count as u64;
                self.served += count as u64;
                if self.payload_remaining == 0 {
                    self.advance();
                }
                return Ok(count);
            }
            Ok(0)
        }
    }

    /// Reports one interruption and then end of stream.
    struct InterruptedThenEnd {
        interrupted: bool,
    }

    impl Read for InterruptedThenEnd {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
            }
            let _ = buffer;
            Ok(0)
        }
    }

    #[test]
    fn the_documented_limits_are_what_they_say() {
        assert_eq!(LENGTH_PREFIX_BYTES, 8);
        assert_eq!(MAX_PAYLOAD_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_TOTAL_BYTES, 64 * 1024 * 1024);
    }

    #[test]
    fn an_empty_payload_is_eight_zero_bytes() {
        let mut writer = FrameWriter::new(Vec::new(), 1);
        writer.write_payload(b"").unwrap();
        let stream = writer.finish().unwrap();
        assert_eq!(stream, [0u8, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn one_payload_is_a_prefix_and_its_bytes() {
        let mut writer = FrameWriter::new(Vec::new(), 1);
        writer.write_payload(b"hi").unwrap();
        let stream = writer.finish().unwrap();
        assert_eq!(stream, [0, 0, 0, 0, 0, 0, 0, 2, b'h', b'i']);
    }

    #[test]
    fn several_payloads_keep_their_order() {
        let mut writer = FrameWriter::new(Vec::new(), 3);
        writer.write_payload(b"").unwrap();
        writer.write_payload(b"a").unwrap();
        writer.write_payload(b"bc").unwrap();
        let stream = writer.finish().unwrap();
        assert_eq!(
            stream,
            [
                0, 0, 0, 0, 0, 0, 0, 0, // empty
                0, 0, 0, 0, 0, 0, 0, 1, b'a', // one byte
                0, 0, 0, 0, 0, 0, 0, 2, b'b', b'c', // two bytes
            ]
        );
    }

    #[test]
    fn a_length_prefix_is_big_endian() {
        let payload = vec![0u8; 258];
        let mut writer = FrameWriter::new(Vec::new(), 1);
        writer.write_payload(&payload).unwrap();
        let stream = writer.finish().unwrap();
        assert_eq!(&stream[..LENGTH_PREFIX_BYTES], &[0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(stream.len(), LENGTH_PREFIX_BYTES + 258);
    }

    #[test]
    fn a_stream_round_trips() {
        let payloads: Vec<Vec<u8>> = vec![vec![], vec![1, 2, 3], vec![0xff; 300], vec![]];
        let mut writer = FrameWriter::new(Vec::new(), payloads.len());
        for payload in &payloads {
            writer.write_payload(payload).unwrap();
        }
        let stream = writer.finish().unwrap();

        let mut reader = FrameReader::new(stream.as_slice(), payloads.len());
        for payload in &payloads {
            assert_eq!(&reader.read_payload().unwrap(), payload);
        }
        reader.expect_end().unwrap();
    }

    #[test]
    fn short_reads_and_short_writes_carry_the_same_bytes() {
        let payloads: [&[u8]; 3] = [b"", b"one", b"three"];
        let mut writer = FrameWriter::new(ChunkedWriter { bytes: Vec::new(), chunk: 1 }, payloads.len());
        for payload in payloads {
            writer.write_payload(payload).unwrap();
        }
        let stream = writer.finish().unwrap();
        assert_eq!(
            stream.bytes,
            [
                0, 0, 0, 0, 0, 0, 0, 0, //
                0, 0, 0, 0, 0, 0, 0, 3, b'o', b'n', b'e', //
                0, 0, 0, 0, 0, 0, 0, 5, b't', b'h', b'r', b'e', b'e',
            ]
        );

        let mut reader = FrameReader::new(
            ChunkedReader { data: &stream.bytes, position: 0, chunk: 1 },
            payloads.len(),
        );
        for payload in payloads {
            assert_eq!(reader.read_payload().unwrap(), payload);
        }
        reader.expect_end().unwrap();
    }

    #[test]
    fn an_interrupted_end_of_stream_is_retried() {
        let mut reader = FrameReader::new(InterruptedThenEnd { interrupted: false }, 0);
        reader.expect_end().unwrap();
    }

    #[test]
    fn a_payload_at_the_limit_is_read_and_one_byte_over_is_refused() {
        let mut stream = ZeroStream::new(&[MAX_PAYLOAD_BYTES]);
        let mut reader = FrameReader::new(&mut stream, 1);
        assert_eq!(reader.read_payload().unwrap().len() as u64, MAX_PAYLOAD_BYTES);
        reader.expect_end().unwrap();

        // One byte over, from a reader that would refuse to serve the payload:
        // the limit has to be settled from the prefix alone.
        let mut reader = FrameReader::new(PrefixOnlyReader::new(MAX_PAYLOAD_BYTES + 1), 1);
        let error = reader.read_payload().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("per-payload limit"), "{error}");
    }

    #[test]
    fn an_impossible_length_is_refused_without_reading() {
        for length in [u64::MAX, u64::MAX / 2, MAX_TOTAL_BYTES + 1, MAX_PAYLOAD_BYTES + 1] {
            let mut reader = FrameReader::new(PrefixOnlyReader::new(length), 1);
            let error = reader.read_payload().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "for {length}");
        }
    }

    #[test]
    fn the_aggregate_limit_is_checked_before_the_allocation() {
        let mut stream = ZeroStream::new(&[
            MAX_PAYLOAD_BYTES,
            MAX_PAYLOAD_BYTES,
            MAX_PAYLOAD_BYTES,
            MAX_PAYLOAD_BYTES,
            1,
        ]);
        let mut reader = FrameReader::new(&mut stream, 5);
        for _ in 0..4 {
            assert_eq!(reader.read_payload().unwrap().len() as u64, MAX_PAYLOAD_BYTES);
        }
        let error = reader.read_payload().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("aggregate limit"), "{error}");
        // Only the fifth prefix was consumed: no byte of the refused payload
        // was asked for, so nothing was allocated for it either.
        let frames = 4 * (MAX_PAYLOAD_BYTES + LENGTH_PREFIX_BYTES as u64);
        assert_eq!(stream.served, frames + LENGTH_PREFIX_BYTES as u64);
    }

    #[test]
    fn the_writer_refuses_an_oversized_payload_before_writing() {
        let payload = vec![0u8; MAX_PAYLOAD_BYTES as usize + 1];
        let mut writer = FrameWriter::new(Vec::new(), 1);
        let error = writer.write_payload(&payload).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("per-payload limit"), "{error}");

        // The stream is untouched: no prefix was written for the refused
        // payload.
        writer.write_payload(b"ok").unwrap();
        let stream = writer.finish().unwrap();
        assert_eq!(stream, [0, 0, 0, 0, 0, 0, 0, 2, b'o', b'k']);
    }

    #[test]
    fn the_writer_refuses_a_total_over_the_aggregate_limit() {
        let payload = vec![0u8; MAX_PAYLOAD_BYTES as usize];
        let mut writer = FrameWriter::new(io::sink(), 5);
        for _ in 0..4 {
            writer.write_payload(&payload).unwrap();
        }
        let error = writer.write_payload(b"x").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("aggregate limit"), "{error}");
    }

    #[test]
    fn a_stream_must_carry_exactly_the_announced_count() {
        // The writer refuses to finish early.
        let mut writer = FrameWriter::new(Vec::new(), 2);
        writer.write_payload(b"a").unwrap();
        let error = writer.finish().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        // The writer refuses a payload past the announced count, and writes
        // nothing for it.
        let mut writer = FrameWriter::new(Vec::new(), 1);
        writer.write_payload(b"a").unwrap();
        let error = writer.write_payload(b"b").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let stream = writer.finish().unwrap();
        assert_eq!(stream, [0, 0, 0, 0, 0, 0, 0, 1, b'a']);

        // The reader refuses to be asked for more than was announced.
        let empty_frame = [0u8; LENGTH_PREFIX_BYTES];
        let mut reader = FrameReader::new(&empty_frame[..], 1);
        assert_eq!(reader.read_payload().unwrap(), Vec::<u8>::new());
        let error = reader.read_payload().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        // A stream that ends before the announced count is an unexpected end.
        let mut writer = FrameWriter::new(Vec::new(), 1);
        writer.write_payload(b"a").unwrap();
        let short = writer.finish().unwrap();
        let mut reader = FrameReader::new(short.as_slice(), 2);
        assert_eq!(reader.read_payload().unwrap(), b"a");
        let error = reader.read_payload().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_truncated_length_prefix_is_an_unexpected_end() {
        for length in 0..LENGTH_PREFIX_BYTES {
            let stream = vec![0u8; length];
            let mut reader = FrameReader::new(stream.as_slice(), 1);
            let error = reader.read_payload().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "for {length} bytes");
        }

        // Seven bytes of a prefix that announced four.
        let stream = vec![0, 0, 0, 0, 0, 0, 0, 4, 1, 2];
        let mut reader = FrameReader::new(stream.as_slice(), 1);
        let error = reader.read_payload().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_trailing_byte_fails_the_end_of_stream() {
        let mut writer = FrameWriter::new(Vec::new(), 1);
        writer.write_payload(b"x").unwrap();
        let stream = writer.finish().unwrap();

        // A whole extra frame is trailing data.
        let mut with_frame = stream.clone();
        with_frame.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, b'y']);
        // So is a single stray byte.
        let mut with_byte = stream.clone();
        with_byte.push(0);
        // And so is a newline after the last frame.
        let mut with_newline = stream.clone();
        with_newline.push(b'\n');

        for trailing in [with_frame, with_byte, with_newline] {
            let mut reader = FrameReader::new(trailing.as_slice(), 1);
            assert_eq!(reader.read_payload().unwrap(), b"x");
            let error = reader.expect_end().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("trailing data"), "{error}");
        }

        // The same stream without the trailing byte ends.
        let mut reader = FrameReader::new(stream.as_slice(), 1);
        assert_eq!(reader.read_payload().unwrap(), b"x");
        reader.expect_end().unwrap();
    }

    #[test]
    fn the_end_of_stream_requires_every_announced_payload() {
        let mut writer = FrameWriter::new(Vec::new(), 2);
        writer.write_payload(b"a").unwrap();
        writer.write_payload(b"b").unwrap();
        let stream = writer.finish().unwrap();

        let mut reader = FrameReader::new(stream.as_slice(), 2);
        assert_eq!(reader.read_payload().unwrap(), b"a");
        let error = reader.expect_end().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        // A stream that announced nothing has ended as soon as it is empty.
        let empty: [u8; 0] = [];
        let mut reader = FrameReader::new(&empty[..], 0);
        reader.expect_end().unwrap();
    }

    #[test]
    fn a_zero_length_stream_is_a_stream_of_nothing() {
        let writer = FrameWriter::new(Vec::new(), 0);
        let stream = writer.finish().unwrap();
        assert!(stream.is_empty());

        let mut reader = FrameReader::new(stream.as_slice(), 0);
        reader.expect_end().unwrap();
        assert!(reader.read_payload().is_err());
    }
}
