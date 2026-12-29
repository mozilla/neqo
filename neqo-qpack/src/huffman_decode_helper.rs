// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::{array, num::NonZeroU8, sync::LazyLock};

use crate::huffman_table::HUFFMAN_TABLE;

/// The number of bits that [`Decoder::lookup`] resolves with a single table access. All the
/// characters that are common in field lines have codes of at most this length.
const SHORT_BITS: u32 = 8;

#[derive(Debug, Clone, Copy)]
pub struct Symbol {
    pub value: u16,
    /// The length of the code for this symbol, in bits.
    pub len: NonZeroU8,
}

pub struct Decoder {
    /// All codes, aligned to the most significant bit and in ascending order.
    codes: Vec<(u32, Symbol)>,
    /// The symbol whose code the index starts with, unless that code is longer than the index.
    short: [Option<Symbol>; 1 << SHORT_BITS],
}

pub static HUFFMAN_DECODER: LazyLock<Decoder> = LazyLock::new(Decoder::new);

impl Decoder {
    fn new() -> Self {
        let mut codes = (0..)
            .zip(HUFFMAN_TABLE)
            .filter_map(|(value, e)| {
                let len = NonZeroU8::new(e.len)?;
                Some((
                    e.val << (u32::BITS - u32::from(e.len)),
                    Symbol { value, len },
                ))
            })
            .collect::<Vec<_>>();
        codes.sort_unstable_by_key(|(code, _)| *code);
        let short = array::from_fn(|i| {
            let bits = u32::try_from(i).ok()? << (u32::BITS - SHORT_BITS);
            Some(Self::search(&codes, bits)).filter(|s| u32::from(s.len.get()) <= SHORT_BITS)
        });
        Self { codes, short }
    }

    /// Find the symbol whose code `bits` starts with. No code is a prefix of another and every
    /// sequence of bits starts with a code, so it is the last code that is not above `bits`.
    fn search(codes: &[(u32, Symbol)], bits: u32) -> Symbol {
        codes[codes.partition_point(|(code, _)| *code <= bits) - 1].1
    }

    /// Find the symbol whose code `bits` starts with, from the most significant bit.
    pub fn lookup(&self, bits: u32) -> Symbol {
        self.short[(bits >> (u32::BITS - SHORT_BITS)) as usize]
            .unwrap_or_else(|| Self::search(&self.codes, bits))
    }
}
