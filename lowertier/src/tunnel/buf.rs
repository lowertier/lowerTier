use std::collections::VecDeque;
use std::io::IoSlice;

use bytes::{Buf, BufMut, Bytes, BytesMut};

#[derive(Debug)]
pub(crate) struct BufList<T> {
    bufs: VecDeque<T>,
    remaining: usize,
}

impl<T: Buf> BufList<T> {
    pub(crate) fn new() -> BufList<T> {
        BufList {
            bufs: VecDeque::new(),
            remaining: 0,
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, buf: T) {
        let len = buf.remaining();
        debug_assert!(len > 0);
        self.remaining += len;
        self.bufs.push_back(buf);
    }

    #[inline]
    pub(crate) fn bufs_cnt(&self) -> usize {
        self.bufs.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.remaining == 0
    }
}

impl BufList<Bytes> {
    /// Split up to `max_bytes` from the front without copying payloads.
    pub(crate) fn split_to(&mut self, max_bytes: usize) -> BufList<Bytes> {
        let mut out = BufList::new();
        let mut left = max_bytes.min(self.remaining);
        while left > 0 {
            let front_len = self
                .bufs
                .front()
                .expect("remaining matches queued buffers")
                .len();
            if front_len <= left {
                let buf = self.bufs.pop_front().unwrap();
                self.remaining -= front_len;
                left -= front_len;
                out.push(buf);
            } else {
                let chunk = self.bufs.front_mut().unwrap().split_to(left);
                self.remaining -= left;
                left = 0;
                out.push(chunk);
            }
        }
        out
    }
}

impl<T: Buf> Buf for BufList<T> {
    #[inline]
    fn remaining(&self) -> usize {
        self.remaining
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        self.bufs.front().map(Buf::chunk).unwrap_or_default()
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        assert!(cnt <= self.remaining, "advance exceeds remaining bytes");
        self.remaining -= cnt;
        while cnt > 0 {
            {
                let front = &mut self.bufs[0];
                let rem = front.remaining();
                if rem > cnt {
                    front.advance(cnt);
                    return;
                } else {
                    front.advance(rem);
                    cnt -= rem;
                }
            }
            self.bufs.pop_front();
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let mut vecs = 0;
        for buf in &self.bufs {
            vecs += buf.chunks_vectored(&mut dst[vecs..]);
            if vecs == dst.len() {
                break;
            }
        }
        vecs
    }

    #[inline]
    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        assert!(len <= self.remaining, "`len` greater than remaining");
        // Our inner buffer may have an optimized version of copy_to_bytes, and if the whole
        // request can be fulfilled by the front buffer, we can take advantage.
        match self.bufs.front_mut() {
            Some(front) if front.remaining() == len => {
                let b = front.copy_to_bytes(len);
                self.bufs.pop_front();
                self.remaining -= len;
                b
            }
            Some(front) if front.remaining() > len => {
                self.remaining -= len;
                front.copy_to_bytes(len)
            }
            _ => {
                let mut bm = BytesMut::with_capacity(len);
                bm.put(self.take(len));
                bm.freeze()
            }
        }
    }
}
