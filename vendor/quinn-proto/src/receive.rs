//! Owned socket storage shared by disjoint mutable UDP segments.
use bytes::BytesMut;
use std::num::NonZeroUsize;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Retention {
    pub(crate) bytes: usize,
    // Allocation base, used only for equality while a live view pins the allocation.
    pub(crate) slot: Option<NonZeroUsize>,
    // Short GRO tails and key transitions use the ordinary frame decoder.
    pub(crate) general_parser: bool,
}

impl From<usize> for Retention {
    fn from(bytes: usize) -> Self {
        Self {
            bytes,
            slot: None,
            general_parser: false,
        }
    }
}

/// A mutable segment with provenance that cannot be supplied by an external slice.
#[derive(Debug)]
pub struct ReceiveSegment {
    pub(crate) data: BytesMut,
    pub(crate) retention: Retention,
}

/// Reusable receive storage. The endpoint keeps the unused suffix while packets
/// own non-overlapping prefixes. Only bytes can decide when reclamation is safe.
#[derive(Debug)]
pub struct ReceiveSlot {
    data: BytesMut,
    allocation: Retention,
}

impl ReceiveSlot {
    /// Allocate initialized writable socket storage.
    pub fn new(size: usize) -> Self {
        let data = BytesMut::zeroed(size);
        Self {
            allocation: Retention {
                bytes: data.capacity(),
                slot: NonZeroUsize::new(data.as_ptr() as usize),
                general_parser: false,
            },
            data,
        }
    }

    /// Current writable suffix.
    pub fn writable(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Bytes available before this slot needs recycling.
    pub fn remaining(&self) -> usize {
        self.data.len()
    }

    /// Full backing allocation, including prefixes held by consumers.
    pub fn allocation_size(&self) -> usize {
        self.allocation.bytes
    }

    /// Retired slots no longer need their writable suffix.
    pub fn reclaim(&mut self) -> bool {
        self.reclaim_for(0)
    }

    /// Grow only after all segments have been returned. Replace the slot
    /// before initializing it so a promotion never clears both allocations.
    pub fn reclaim_for(&mut self, minimum: usize) -> bool {
        self.data.clear();
        if !self.data.try_reclaim(self.allocation.bytes) {
            return false;
        }
        if minimum > self.allocation.bytes {
            *self = Self::new(minimum);
            return true;
        }
        self.data.resize(self.allocation.bytes, 0);
        debug_assert_eq!(
            self.allocation.slot,
            NonZeroUsize::new(self.data.as_ptr() as usize)
        );
        true
    }

    /// Split a kernel message. Under pool pressure, copy the message once
    /// before splitting, leaving the writable slot available for the next read.
    pub fn segments(
        &mut self,
        len: usize,
        stride: usize,
        compact: bool,
    ) -> impl Iterator<Item = ReceiveSegment> + use<> {
        let stride = if stride == 0 { len.max(1) } else { stride };
        let (mut data, allocation) = if compact {
            let copy = BytesMut::from(&self.data[..len]);
            let allocation = Retention {
                bytes: copy.capacity(),
                slot: NonZeroUsize::new(copy.as_ptr() as usize),
                general_parser: false,
            };
            (copy, allocation)
        } else {
            (self.data.split_to(len), self.allocation)
        };
        std::iter::from_fn(move || {
            if data.is_empty() {
                return None;
            }
            let general_parser = data.len() < stride;
            Some(ReceiveSegment {
                // The common non-GRO case needs no second reference count bump.
                data: if data.len() <= stride {
                    std::mem::take(&mut data)
                } else {
                    data.split_to(stride)
                },
                retention: Retention {
                    general_parser,
                    ..allocation
                },
            })
        })
    }
}
