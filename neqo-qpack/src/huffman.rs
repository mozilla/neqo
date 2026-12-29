// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::{mem, num::NonZeroU32};

use crate::{Error, Res, huffman_decode_helper::HUFFMAN_DECODER, huffman_table::HUFFMAN_TABLE};

/// Decodes huffman encoded input.
///
/// # Errors
///
/// This function may return `Error::HuffmanDecompression` if `input` is not a correct
/// huffman-encoded array of bits.
pub fn decode(mut input: &[u8]) -> Res<Vec<u8>> {
    let decoder = &*HUFFMAN_DECODER;
    let mut output = Vec::with_capacity(input.len() * 2); // Huffman typically expands, so start with a reasonable guestimate.
    // Bits that are not decoded yet, aligned to the most significant bit and followed by zeros.
    let mut bits: u64 = 0;
    let mut available: u32 = 0;
    loop {
        // Codes are at most 30 bits long.
        if available < u32::BITS {
            if let Some((next, rest)) = input.split_first_chunk() {
                bits |= u64::from(u32::from_be_bytes(*next)) << (u32::BITS - available);
                available += u32::BITS;
                input = rest;
            } else {
                for b in mem::take(&mut input) {
                    available += u8::BITS;
                    bits |= u64::from(*b) << (u64::BITS - available);
                }
            }
        }
        let symbol = decoder.lookup((bits >> u32::BITS) as u32);
        let len = NonZeroU32::from(symbol.len).get();
        if len > available {
            break;
        }
        output.push(u8::try_from(symbol.value).map_err(|_| Error::HuffmanDecompression)?);
        bits <<= len;
        available -= len;
    }

    // What remains has to be padding: less than a byte, with all bits set.
    if available < u8::BITS && bits.leading_ones() == available {
        Ok(output)
    } else {
        Err(Error::HuffmanDecompression)
    }
}

/// # Panics
///
/// Never, but rust doesn't know that.
#[must_use]
pub fn encode(input: &[u8]) -> Vec<u8> {
    let mut output: Vec<u8> = Vec::with_capacity(input.len()); // Huffman compresses, so this should be big enough to not reallocate.
    let mut left: u8 = 8;
    let mut saved: u8 = 0;
    for c in input {
        let mut e = HUFFMAN_TABLE[usize::from(*c)];

        // Fill the previous byte
        if e.len < left {
            let b = (e.val & 0xFF) as u8; // Safe due to the mask.
            saved |= b << (left - e.len);
            left -= e.len;
            e.len = 0;
        } else {
            let v: u8 = u8::try_from(e.val >> (e.len - left)).expect("fits into u8");
            saved |= v;
            output.push(saved);
            e.len -= left;
            left = 8;
            saved = 0;
        }

        // Write full bytes
        while e.len >= 8 {
            let v: u8 = ((e.val >> (e.len - 8)) & 0xFF) as u8; // Safe due to the mask.
            output.push(v);
            e.len -= 8;
        }

        // Write the rest into saved.
        if e.len > 0 {
            saved = u8::try_from(e.val & ((1 << e.len) - 1)).expect("fits into u8") << (8 - e.len);
            left = 8 - e.len;
        }
    }

    if left < 8 {
        let v: u8 = (1 << left) - 1;
        saved |= v;
        output.push(saved);
    }

    output
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{Error, decode, encode};

    struct TestElement {
        pub val: &'static [u8],
        pub res: &'static [u8],
    }
    const TEST_CASES: &[TestElement] = &[
        TestElement {
            val: b"www.example.com",
            res: &[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
            ],
        },
        TestElement {
            val: b"no-cache",
            res: &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf],
        },
        TestElement {
            val: b"custom-key",
            res: &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
        },
        TestElement {
            val: b"custom-value",
            res: &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
        },
        TestElement {
            val: b"private",
            res: &[0xae, 0xc3, 0x77, 0x1a, 0x4b],
        },
        TestElement {
            val: b"Mon, 21 Oct 2013 20:13:21 GMT",
            res: &[
                0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b,
                0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff,
            ],
        },
        TestElement {
            val: b"https://www.example.com",
            res: &[
                0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae, 0x82,
                0xae, 0x43, 0xd3,
            ],
        },
        TestElement {
            val: b"Mon, 21 Oct 2013 20:13:22 GMT",
            res: &[
                0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b,
                0x81, 0x66, 0xe0, 0x84, 0xa6, 0x2d, 0x1b, 0xff,
            ],
        },
        TestElement {
            val: b"gzip",
            res: &[0x9b, 0xd9, 0xab],
        },
        TestElement {
            val: b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            res: &[
                0x94, 0xe7, 0x82, 0x1d, 0xd7, 0xf2, 0xe6, 0xc7, 0xb3, 0x35, 0xdf, 0xdf, 0xcd, 0x5b,
                0x39, 0x60, 0xd5, 0xaf, 0x27, 0x08, 0x7f, 0x36, 0x72, 0xc1, 0xab, 0x27, 0x0f, 0xb5,
                0x29, 0x1f, 0x95, 0x87, 0x31, 0x60, 0x65, 0xc0, 0x03, 0xed, 0x4e, 0xe5, 0xb1, 0x06,
                0x3d, 0x50, 0x07,
            ],
        },
        TestElement {
            val: b"<?\\ >",
            res: &[0xff, 0xf9, 0xfe, 0x7f, 0xff, 0x05, 0x3f, 0xef],
        },
    ];

    const WRONG_END: &[u8] = &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xaf];

    #[test]
    fn encoder() {
        for e in TEST_CASES {
            let out = encode(e.val);
            assert_eq!(out[..], *e.res);
        }
    }

    #[test]
    fn decoder() {
        for e in TEST_CASES {
            let res = decode(e.res);
            assert!(res.is_ok());
            assert_eq!(res.unwrap()[..], *e.val);
        }
    }

    #[test]
    fn decoder_error_wrong_ending() {
        assert_eq!(decode(WRONG_END), Err(Error::HuffmanDecompression));
    }

    #[test]
    fn every_byte() {
        // Codes of every length, at every bit offset.
        for b in 0..=u8::MAX {
            for n in 0..8 {
                let mut input = vec![b'0'; n];
                input.extend([b, b'a', b]);
                let encoded = encode(&input);
                assert_eq!(decode(&encoded).as_ref(), Ok(&input));
            }
        }
    }

    #[test]
    fn decoder_padding() {
        const LONG_PADDING: &[u8] = &[0x07, 0xff]; // "0", then 11 bits of padding.
        const EOS: &[u8] = &[0xff; 4];

        assert_eq!(decode(&[]), Ok(vec![]));
        assert_eq!(decode(&[0x07]), Ok(b"0".to_vec()));
        assert_eq!(decode(&[0x7f]), Ok(b"9".to_vec()));
        for input in [&[0x06], &[0xff], LONG_PADDING, EOS] {
            assert_eq!(decode(input), Err(Error::HuffmanDecompression));
        }
    }
}
