// ===========================================================================
// QuantaVirt Host Agent — Minimal NBD client (backup data plane)
// File: tools/quantavirt-agent/src/backup/nbd.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================
//
// QEMU has no QMP command that returns a dirty bitmap's bits or a block
// node's data; the supported way out is its built-in NBD server. This is
// the small subset of the NBD protocol
// (https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md)
// the agent needs, over the Unix socket of a read-only export:
//
//   handshake   fixed newstyle; NBD_OPT_STRUCTURED_REPLY;
//               NBD_OPT_SET_META_CONTEXT "qemu:dirty-bitmap:<name>";
//               NBD_OPT_GO
//   commands    NBD_CMD_READ, NBD_CMD_BLOCK_STATUS, NBD_CMD_DISC
//
// One request is in flight at a time.

use std::io::{Error, ErrorKind, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream};

const NBDMAGIC: u64 = 0x4e42_444d_4147_4943;
const IHAVEOPT: u64 = 0x4948_4156_454F_5054;
const OPT_REPLY_MAGIC: u64 = 0x0003_e889_0455_65a9;
const REQUEST_MAGIC: u32 = 0x2560_9513;
const SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;
const STRUCTURED_REPLY_MAGIC: u32 = 0x668e_33ef;

const FLAG_FIXED_NEWSTYLE: u16 = 1;
const FLAG_NO_ZEROES: u16 = 2;

const OPT_GO: u32 = 7;
const OPT_STRUCTURED_REPLY: u32 = 8;
const OPT_SET_META_CONTEXT: u32 = 10;

const REP_ACK: u32 = 1;
const REP_INFO: u32 = 3;
const REP_META_CONTEXT: u32 = 4;
const REP_FLAG_ERROR: u32 = 1 << 31;
const INFO_EXPORT: u16 = 0;

const CMD_READ: u16 = 0;
const CMD_WRITE: u16 = 1;
const CMD_DISC: u16 = 2;
const CMD_FLUSH: u16 = 3;
const CMD_BLOCK_STATUS: u16 = 7;

const REPLY_FLAG_DONE: u16 = 1;
const REPLY_TYPE_NONE: u16 = 0;
const REPLY_TYPE_OFFSET_DATA: u16 = 1;
const REPLY_TYPE_OFFSET_HOLE: u16 = 2;
const REPLY_TYPE_BLOCK_STATUS: u16 = 5;
const REPLY_TYPE_ERROR_BIT: u16 = 1 << 15;

/// Status bit of the `qemu:dirty-bitmap:` context: the extent is dirty.
pub const STATE_DIRTY: u32 = 1;

/// Largest payload QEMU's NBD server accepts in one request.
pub const MAX_REQUEST: u32 = 32 << 20;

fn proto(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, format!("NBD: {}", msg.into()))
}

/// One block-status extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub length: u32,
    pub flags: u32,
}

pub struct NbdClient<S: AsyncRead + AsyncWrite> {
    io: BufStream<S>,
    size: u64,
    meta_context_id: Option<u32>,
    next_cookie: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> NbdClient<S> {
    /// Negotiate export `export`, optionally with one metadata context
    /// (e.g. `qemu:dirty-bitmap:qv-cbt-7`) that must be offered.
    pub async fn connect(stream: S, export: &str, meta_context: Option<&str>) -> Result<Self> {
        let mut io = BufStream::new(stream);
        if io.read_u64().await? != NBDMAGIC {
            return Err(proto("not an NBD server"));
        }
        if io.read_u64().await? != IHAVEOPT {
            return Err(proto("server does not speak newstyle negotiation"));
        }
        let hflags = io.read_u16().await?;
        if hflags & FLAG_FIXED_NEWSTYLE == 0 {
            return Err(proto("server does not support fixed newstyle negotiation"));
        }
        let cflags = FLAG_FIXED_NEWSTYLE as u32 | (hflags & FLAG_NO_ZEROES) as u32;
        io.write_u32(cflags).await?;

        let mut c = Self {
            io,
            size: 0,
            meta_context_id: None,
            next_cookie: 1,
        };

        c.send_option(OPT_STRUCTURED_REPLY, &[]).await?;
        c.expect_ack(OPT_STRUCTURED_REPLY).await?;

        if let Some(ctx) = meta_context {
            let mut data = Vec::new();
            data.extend_from_slice(&(export.len() as u32).to_be_bytes());
            data.extend_from_slice(export.as_bytes());
            data.extend_from_slice(&1u32.to_be_bytes());
            data.extend_from_slice(&(ctx.len() as u32).to_be_bytes());
            data.extend_from_slice(ctx.as_bytes());
            c.send_option(OPT_SET_META_CONTEXT, &data).await?;
            loop {
                let (ty, payload) = c.read_option_reply(OPT_SET_META_CONTEXT).await?;
                match ty {
                    REP_ACK => break,
                    REP_META_CONTEXT if payload.len() >= 4 => {
                        let id = u32::from_be_bytes(payload[..4].try_into().unwrap());
                        if &payload[4..] == ctx.as_bytes() {
                            c.meta_context_id = Some(id);
                        }
                    }
                    _ => {}
                }
            }
            if c.meta_context_id.is_none() {
                return Err(proto(format!("server did not offer context {:?}", ctx)));
            }
        }

        let mut data = Vec::new();
        data.extend_from_slice(&(export.len() as u32).to_be_bytes());
        data.extend_from_slice(export.as_bytes());
        data.extend_from_slice(&0u16.to_be_bytes());
        c.send_option(OPT_GO, &data).await?;
        let mut have_size = false;
        loop {
            let (ty, payload) = c.read_option_reply(OPT_GO).await?;
            match ty {
                REP_ACK => break,
                REP_INFO if payload.len() >= 12 => {
                    if u16::from_be_bytes([payload[0], payload[1]]) == INFO_EXPORT {
                        c.size = u64::from_be_bytes(payload[2..10].try_into().unwrap());
                        have_size = true;
                    }
                }
                _ => {}
            }
        }
        if !have_size {
            return Err(proto("server did not report the export size"));
        }
        Ok(c)
    }

    /// Export size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Block status of the negotiated metadata context from `offset`. The
    /// server may describe less than `length`; it describes at least one
    /// byte.
    pub async fn block_status(&mut self, offset: u64, length: u32) -> Result<Vec<Extent>> {
        let ctx = self
            .meta_context_id
            .ok_or_else(|| proto("no metadata context negotiated"))?;
        let cookie = self.send_request(CMD_BLOCK_STATUS, offset, length).await?;
        let mut extents = Vec::new();
        let mut error = None;
        loop {
            let (flags, ty, payload) = match self.read_reply(cookie).await? {
                Reply::Simple { error: 0 } => break,
                Reply::Simple { error } => return Err(nbd_errno(error, "block status")),
                Reply::Structured { flags, ty, payload } => (flags, ty, payload),
            };
            match ty {
                REPLY_TYPE_BLOCK_STATUS => {
                    if payload.len() < 4 || (payload.len() - 4) % 8 != 0 {
                        return Err(proto("malformed block status chunk"));
                    }
                    let id = u32::from_be_bytes(payload[..4].try_into().unwrap());
                    if id == ctx {
                        for d in payload[4..].chunks_exact(8) {
                            extents.push(Extent {
                                length: u32::from_be_bytes(d[..4].try_into().unwrap()),
                                flags: u32::from_be_bytes(d[4..].try_into().unwrap()),
                            });
                        }
                    }
                }
                REPLY_TYPE_NONE => {}
                t if t & REPLY_TYPE_ERROR_BIT != 0 => {
                    error = Some(structured_error(&payload, "block status"))
                }
                t => return Err(proto(format!("unexpected reply chunk type {}", t))),
            }
            if flags & REPLY_FLAG_DONE != 0 {
                break;
            }
        }
        if let Some(e) = error {
            return Err(e);
        }
        if extents.iter().all(|e| e.length == 0) {
            return Err(proto("empty block status reply"));
        }
        Ok(extents)
    }

    /// Read `length` bytes at `offset` (holes come back as zeroes).
    pub async fn read(&mut self, offset: u64, length: u32) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(length as u64)
            .filter(|e| *e <= self.size)
            .ok_or_else(|| proto("read past the end of the export"))?;
        let cookie = self.send_request(CMD_READ, offset, length).await?;
        let mut buf = vec![0u8; length as usize];
        let mut error = None;
        let in_range =
            |off: u64, len: u64| off >= offset && off.checked_add(len).is_some_and(|e| e <= end);
        loop {
            let (flags, ty, payload) = match self.read_reply(cookie).await? {
                Reply::Simple { error: 0 } => {
                    // Server ignored structured replies for this read.
                    self.io.read_exact(&mut buf).await?;
                    return Ok(buf);
                }
                Reply::Simple { error } => return Err(nbd_errno(error, "read")),
                Reply::Structured { flags, ty, payload } => (flags, ty, payload),
            };
            match ty {
                REPLY_TYPE_OFFSET_DATA => {
                    if payload.len() < 8 {
                        return Err(proto("malformed data chunk"));
                    }
                    let off = u64::from_be_bytes(payload[..8].try_into().unwrap());
                    let data = &payload[8..];
                    if !in_range(off, data.len() as u64) {
                        return Err(proto("data chunk outside the request"));
                    }
                    let at = (off - offset) as usize;
                    buf[at..at + data.len()].copy_from_slice(data);
                }
                REPLY_TYPE_OFFSET_HOLE => {
                    if payload.len() != 12 {
                        return Err(proto("malformed hole chunk"));
                    }
                    let off = u64::from_be_bytes(payload[..8].try_into().unwrap());
                    let len = u32::from_be_bytes(payload[8..].try_into().unwrap()) as u64;
                    if !in_range(off, len) {
                        return Err(proto("hole chunk outside the request"));
                    }
                    let at = (off - offset) as usize;
                    buf[at..at + len as usize].fill(0);
                }
                REPLY_TYPE_NONE => {}
                t if t & REPLY_TYPE_ERROR_BIT != 0 => {
                    error = Some(structured_error(&payload, "read"))
                }
                t => return Err(proto(format!("unexpected reply chunk type {}", t))),
            }
            if flags & REPLY_FLAG_DONE != 0 {
                break;
            }
        }
        match error {
            Some(e) => Err(e),
            None => Ok(buf),
        }
    }

    /// Write `data` at `offset` (at most MAX_REQUEST bytes).
    pub async fn write(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let length = u32::try_from(data.len())
            .ok()
            .filter(|l| *l <= MAX_REQUEST)
            .ok_or_else(|| proto("write larger than one request"))?;
        offset
            .checked_add(length as u64)
            .filter(|e| *e <= self.size)
            .ok_or_else(|| proto("write past the end of the export"))?;
        let cookie = self
            .send_request_with(CMD_WRITE, offset, length, data)
            .await?;
        self.expect_done(cookie, "write").await
    }

    /// Ask the server to make every completed write durable.
    pub async fn flush(&mut self) -> Result<()> {
        let cookie = self.send_request(CMD_FLUSH, 0, 0).await?;
        self.expect_done(cookie, "flush").await
    }

    /// Wait for the reply to a command that returns no data.
    async fn expect_done(&mut self, cookie: u64, what: &str) -> Result<()> {
        let mut error = None;
        loop {
            let (flags, ty, payload) = match self.read_reply(cookie).await? {
                Reply::Simple { error: 0 } => break,
                Reply::Simple { error } => return Err(nbd_errno(error, what)),
                Reply::Structured { flags, ty, payload } => (flags, ty, payload),
            };
            match ty {
                REPLY_TYPE_NONE => {}
                t if t & REPLY_TYPE_ERROR_BIT != 0 => {
                    error = Some(structured_error(&payload, what))
                }
                t => return Err(proto(format!("unexpected reply chunk type {}", t))),
            }
            if flags & REPLY_FLAG_DONE != 0 {
                break;
            }
        }
        match error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Polite disconnect (NBD_CMD_DISC has no reply).
    pub async fn disconnect(mut self) {
        let _ = self.send_request(CMD_DISC, 0, 0).await;
        let _ = self.io.shutdown().await;
    }

    async fn send_option(&mut self, option: u32, data: &[u8]) -> Result<()> {
        self.io.write_u64(IHAVEOPT).await?;
        self.io.write_u32(option).await?;
        self.io.write_u32(data.len() as u32).await?;
        self.io.write_all(data).await?;
        self.io.flush().await
    }

    /// Next reply to `option`: (reply type, payload). Error replies fail.
    async fn read_option_reply(&mut self, option: u32) -> Result<(u32, Vec<u8>)> {
        if self.io.read_u64().await? != OPT_REPLY_MAGIC {
            return Err(proto("bad option reply magic"));
        }
        if self.io.read_u32().await? != option {
            return Err(proto("option reply for another option"));
        }
        let ty = self.io.read_u32().await?;
        let len = self.io.read_u32().await?;
        if len > 1 << 20 {
            return Err(proto("oversized option reply"));
        }
        let mut payload = vec![0u8; len as usize];
        self.io.read_exact(&mut payload).await?;
        if ty & REP_FLAG_ERROR != 0 {
            return Err(proto(format!(
                "option {} refused (error {:#x}): {}",
                option,
                ty,
                String::from_utf8_lossy(&payload)
            )));
        }
        Ok((ty, payload))
    }

    async fn expect_ack(&mut self, option: u32) -> Result<()> {
        match self.read_option_reply(option).await? {
            (REP_ACK, _) => Ok(()),
            (ty, _) => Err(proto(format!(
                "expected ACK for option {}, got {}",
                option, ty
            ))),
        }
    }

    async fn send_request(&mut self, ty: u16, offset: u64, length: u32) -> Result<u64> {
        self.send_request_with(ty, offset, length, &[]).await
    }

    async fn send_request_with(
        &mut self,
        ty: u16,
        offset: u64,
        length: u32,
        payload: &[u8],
    ) -> Result<u64> {
        let cookie = self.next_cookie;
        self.next_cookie += 1;
        self.io.write_u32(REQUEST_MAGIC).await?;
        self.io.write_u16(0).await?;
        self.io.write_u16(ty).await?;
        self.io.write_u64(cookie).await?;
        self.io.write_u64(offset).await?;
        self.io.write_u32(length).await?;
        self.io.write_all(payload).await?;
        self.io.flush().await?;
        Ok(cookie)
    }

    async fn read_reply(&mut self, cookie: u64) -> Result<Reply> {
        match self.io.read_u32().await? {
            SIMPLE_REPLY_MAGIC => {
                let error = self.io.read_u32().await?;
                if self.io.read_u64().await? != cookie {
                    return Err(proto("reply for an unknown request"));
                }
                Ok(Reply::Simple { error })
            }
            STRUCTURED_REPLY_MAGIC => {
                let flags = self.io.read_u16().await?;
                let ty = self.io.read_u16().await?;
                if self.io.read_u64().await? != cookie {
                    return Err(proto("reply for an unknown request"));
                }
                let len = self.io.read_u32().await?;
                if len > MAX_REQUEST + 64 {
                    return Err(proto("oversized reply chunk"));
                }
                let mut payload = vec![0u8; len as usize];
                self.io.read_exact(&mut payload).await?;
                Ok(Reply::Structured { flags, ty, payload })
            }
            m => Err(proto(format!("bad reply magic {:#x}", m))),
        }
    }
}

enum Reply {
    Simple {
        error: u32,
    },
    Structured {
        flags: u16,
        ty: u16,
        payload: Vec<u8>,
    },
}

fn nbd_errno(errno: u32, what: &str) -> Error {
    Error::other(format!("NBD {} failed: server error {}", what, errno))
}

fn structured_error(payload: &[u8], what: &str) -> Error {
    if payload.len() < 6 {
        return proto("malformed error chunk");
    }
    let errno = u32::from_be_bytes(payload[..4].try_into().unwrap());
    let mlen = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let msg = payload
        .get(6..6 + mlen)
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    Error::other(format!(
        "NBD {} failed: server error {}: {}",
        what, errno, msg
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    /// A small in-memory NBD server: one export with `data`, and a dirty
    /// bitmap context given as extents. Reads of all-zero 4 KiB-aligned
    /// stretches are answered as holes; replies are split into chunks so
    /// the client's reassembly is exercised.
    pub(crate) async fn fake_server(
        stream: DuplexStream,
        export: &'static str,
        mut data: Vec<u8>,
        dirty_ctx: Option<(&'static str, Vec<Extent>)>,
    ) -> Vec<u8> {
        let mut s = BufStream::new(stream);
        s.write_u64(NBDMAGIC).await.unwrap();
        s.write_u64(IHAVEOPT).await.unwrap();
        s.write_u16(FLAG_FIXED_NEWSTYLE | FLAG_NO_ZEROES)
            .await
            .unwrap();
        s.flush().await.unwrap();
        assert_eq!(s.read_u32().await.unwrap() & 1, 1);

        async fn reply(s: &mut BufStream<DuplexStream>, opt: u32, ty: u32, data: &[u8]) {
            s.write_u64(OPT_REPLY_MAGIC).await.unwrap();
            s.write_u32(opt).await.unwrap();
            s.write_u32(ty).await.unwrap();
            s.write_u32(data.len() as u32).await.unwrap();
            s.write_all(data).await.unwrap();
            s.flush().await.unwrap();
        }

        // Option haggling.
        loop {
            // The client may hang up mid-negotiation (that is a test case).
            let Ok(magic) = s.read_u64().await else {
                return data;
            };
            assert_eq!(magic, IHAVEOPT);
            let opt = s.read_u32().await.unwrap();
            let len = s.read_u32().await.unwrap();
            let mut body = vec![0u8; len as usize];
            s.read_exact(&mut body).await.unwrap();
            match opt {
                OPT_STRUCTURED_REPLY => reply(&mut s, opt, REP_ACK, &[]).await,
                OPT_SET_META_CONTEXT => {
                    if let Some((name, _)) = &dirty_ctx {
                        let needle = name.as_bytes();
                        if body.windows(needle.len()).any(|w| w == needle) {
                            let mut d = 7u32.to_be_bytes().to_vec();
                            d.extend_from_slice(needle);
                            reply(&mut s, opt, REP_META_CONTEXT, &d).await;
                        }
                    }
                    reply(&mut s, opt, REP_ACK, &[]).await;
                }
                OPT_GO => {
                    let nlen = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
                    if &body[4..4 + nlen] != export.as_bytes() {
                        reply(&mut s, opt, REP_FLAG_ERROR | 2, b"no such export").await;
                        return data;
                    }
                    // A block-size info first (ignored by the client).
                    let mut bsz = 3u16.to_be_bytes().to_vec();
                    bsz.extend_from_slice(&[0; 12]);
                    reply(&mut s, opt, REP_INFO, &bsz).await;
                    let mut info = INFO_EXPORT.to_be_bytes().to_vec();
                    info.extend_from_slice(&(data.len() as u64).to_be_bytes());
                    info.extend_from_slice(&1u16.to_be_bytes());
                    reply(&mut s, opt, REP_INFO, &info).await;
                    reply(&mut s, opt, REP_ACK, &[]).await;
                    break;
                }
                _ => reply(&mut s, opt, REP_FLAG_ERROR | 1, b"unsupported").await,
            }
        }

        async fn chunk(
            s: &mut BufStream<DuplexStream>,
            done: bool,
            ty: u16,
            cookie: u64,
            p: &[u8],
        ) {
            s.write_u32(STRUCTURED_REPLY_MAGIC).await.unwrap();
            s.write_u16(if done { REPLY_FLAG_DONE } else { 0 })
                .await
                .unwrap();
            s.write_u16(ty).await.unwrap();
            s.write_u64(cookie).await.unwrap();
            s.write_u32(p.len() as u32).await.unwrap();
            s.write_all(p).await.unwrap();
        }

        // Transmission.
        loop {
            let Ok(magic) = s.read_u32().await else {
                return data;
            };
            assert_eq!(magic, REQUEST_MAGIC);
            let _flags = s.read_u16().await.unwrap();
            let ty = s.read_u16().await.unwrap();
            let cookie = s.read_u64().await.unwrap();
            let offset = s.read_u64().await.unwrap();
            let length = s.read_u32().await.unwrap();
            match ty {
                CMD_DISC => return data,
                CMD_WRITE => {
                    let mut p = vec![0u8; length as usize];
                    s.read_exact(&mut p).await.unwrap();
                    data[offset as usize..offset as usize + p.len()].copy_from_slice(&p);
                    s.write_u32(SIMPLE_REPLY_MAGIC).await.unwrap();
                    s.write_u32(0).await.unwrap();
                    s.write_u64(cookie).await.unwrap();
                }
                CMD_FLUSH => chunk(&mut s, true, REPLY_TYPE_NONE, cookie, &[]).await,
                CMD_READ => {
                    let (start, end) = (offset as usize, offset as usize + length as usize);
                    let mut pos = start;
                    while pos < end {
                        let next = ((pos / 4096) + 1) * 4096;
                        let stop = next.min(end);
                        let piece = &data[pos..stop];
                        if piece.iter().all(|b| *b == 0) {
                            let mut p = (pos as u64).to_be_bytes().to_vec();
                            p.extend_from_slice(&((stop - pos) as u32).to_be_bytes());
                            chunk(&mut s, false, REPLY_TYPE_OFFSET_HOLE, cookie, &p).await;
                        } else {
                            let mut p = (pos as u64).to_be_bytes().to_vec();
                            p.extend_from_slice(piece);
                            chunk(&mut s, false, REPLY_TYPE_OFFSET_DATA, cookie, &p).await;
                        }
                        pos = stop;
                    }
                    chunk(&mut s, true, REPLY_TYPE_NONE, cookie, &[]).await;
                }
                CMD_BLOCK_STATUS => {
                    let (_, extents) = dirty_ctx.as_ref().unwrap();
                    // Describe at most two extents per reply, starting at
                    // `offset`, so the client has to come back for more.
                    let mut p = 7u32.to_be_bytes().to_vec();
                    let mut at = 0u64;
                    let mut n = 0;
                    for e in extents {
                        let e_end = at + e.length as u64;
                        if e_end > offset && n < 2 {
                            let from = offset.max(at);
                            p.extend_from_slice(&((e_end - from) as u32).to_be_bytes());
                            p.extend_from_slice(&e.flags.to_be_bytes());
                            n += 1;
                        }
                        at = e_end;
                    }
                    chunk(&mut s, true, REPLY_TYPE_BLOCK_STATUS, cookie, &p).await;
                }
                _ => {
                    let mut p = 22u32.to_be_bytes().to_vec();
                    p.extend_from_slice(&3u16.to_be_bytes());
                    p.extend_from_slice(b"bad");
                    chunk(&mut s, true, REPLY_TYPE_ERROR_BIT | 1, cookie, &p).await;
                }
            }
            s.flush().await.unwrap();
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        let mut d = vec![0u8; len];
        // Data in the first 4 KiB and in the middle; zeroes elsewhere.
        for (i, b) in d[..4096].iter_mut().enumerate() {
            *b = (i % 251) as u8 + 1;
        }
        d[20000..20010].fill(0xAB);
        d
    }

    #[tokio::test]
    async fn reads_reassemble_data_and_hole_chunks() {
        let data = pattern(64 * 1024);
        let (c, s) = tokio::io::duplex(1 << 16);
        let srv = tokio::spawn(fake_server(s, "exp", data.clone(), None));
        let mut client = NbdClient::connect(c, "exp", None).await.unwrap();
        assert_eq!(client.size(), data.len() as u64);
        assert_eq!(client.read(0, 65536).await.unwrap(), data);
        assert_eq!(client.read(19990, 30).await.unwrap(), &data[19990..20020]);
        assert!(client.read(65000, 1000).await.is_err(), "past the end");
        assert!(
            client.block_status(0, 10).await.is_err(),
            "no context negotiated"
        );
        client.disconnect().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn block_status_reports_dirty_extents_of_the_context() {
        let ctx = "qemu:dirty-bitmap:qv-cbt-3";
        let extents = vec![
            Extent {
                length: 65536,
                flags: 0,
            },
            Extent {
                length: 131072,
                flags: STATE_DIRTY,
            },
            Extent {
                length: 65536,
                flags: 0,
            },
        ];
        let (c, s) = tokio::io::duplex(1 << 16);
        let srv = tokio::spawn(fake_server(s, "exp", vec![0; 262144], Some((ctx, extents))));
        let mut client = NbdClient::connect(c, "exp", Some(ctx)).await.unwrap();
        let first = client.block_status(0, 262144).await.unwrap();
        assert_eq!(first.len(), 2, "server answered partially");
        assert_eq!(
            first[1],
            Extent {
                length: 131072,
                flags: STATE_DIRTY
            }
        );
        let rest = client.block_status(196608, 65536).await.unwrap();
        assert_eq!(
            rest,
            vec![Extent {
                length: 65536,
                flags: 0
            }]
        );
        client.disconnect().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn missing_context_or_export_is_an_error() {
        let (c, s) = tokio::io::duplex(1 << 16);
        let srv = tokio::spawn(fake_server(
            s,
            "exp",
            vec![0; 4096],
            Some(("qemu:dirty-bitmap:a", vec![])),
        ));
        let err = NbdClient::connect(c, "exp", Some("qemu:dirty-bitmap:b"))
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("did not offer"), "{err}");
        drop(srv);

        let (c, s) = tokio::io::duplex(1 << 16);
        let srv = tokio::spawn(fake_server(s, "exp", vec![0; 4096], None));
        let err = NbdClient::connect(c, "other", None).await.err().unwrap();
        assert!(err.to_string().contains("refused"), "{err}");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn writes_land_and_stay_inside_the_export() {
        let (c, s) = tokio::io::duplex(1 << 16);
        let srv = tokio::spawn(fake_server(s, "exp", vec![0; 16384], None));
        let mut client = NbdClient::connect(c, "exp", None).await.unwrap();
        client.write(4096, &[0x5a; 8192]).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(client.read(4000, 200).await.unwrap()[96..], [0x5a; 104]);
        assert!(
            client.write(12288, &[1; 8192]).await.is_err(),
            "past the end"
        );
        client.disconnect().await;
        let data = srv.await.unwrap();
        assert!(data[..4096].iter().all(|b| *b == 0));
        assert!(data[4096..12288].iter().all(|b| *b == 0x5a));
        assert!(data[12288..].iter().all(|b| *b == 0));
    }

    #[tokio::test]
    async fn rejects_non_nbd_peers() {
        let (c, mut s) = tokio::io::duplex(1024);
        s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await
            .unwrap();
        assert!(NbdClient::connect(c, "exp", None).await.is_err());
    }
}
