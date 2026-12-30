// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust LZMA-alone (`FORMAT_ALONE`, 13-byte header + raw LZMA1 stream)
//! encoder and decoder with zero external dependencies.

const NUM_STATES: usize = 12;
const NUM_POS_STATES_MAX: usize = 16;
const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_POS_SLOT_BITS: usize = 6;
const START_POS_MODEL_INDEX: usize = 4;
const END_POS_MODEL_INDEX: usize = 14;
const NUM_FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX / 2); // 128
const NUM_ALIGN_BITS: usize = 4;
const MATCH_MIN_LEN: usize = 2;
const MATCH_MAX_LEN: usize = MATCH_MIN_LEN + 8 + 8 + 256 - 1; // 273

const BIT_MODEL_TOTAL_BITS: u32 = 11;
const BIT_MODEL_TOTAL: u32 = 1 << BIT_MODEL_TOTAL_BITS; // 2048
const PROB_INIT: u16 = (BIT_MODEL_TOTAL / 2) as u16; // 1024
const NUM_MOVE_BITS: u32 = 5;
const TOP_VALUE: u32 = 1 << 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaProps {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    pub dict_size: u32,
    pub uncomp_size: Option<u64>,
}

pub fn parse_lzma_alone_header(data: &[u8]) -> Result<LzmaProps, String> {
    if data.len() < 13 {
        return Err(format!(
            "LZMA-alone stream too short ({} bytes; need >= 13)",
            data.len()
        ));
    }
    let mut prop = data[0];
    if prop >= 9 * 5 * 5 {
        return Err(format!("Invalid LZMA properties byte 0x{prop:02x}"));
    }
    let lc = prop % 9;
    prop /= 9;
    let lp = prop % 5;
    let pb = prop / 5;
    let dict_size = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let raw_size = u64::from_le_bytes(data[5..13].try_into().unwrap());
    let uncomp_size = if raw_size == u64::MAX {
        None
    } else {
        Some(raw_size)
    };
    Ok(LzmaProps {
        lc,
        lp,
        pb,
        dict_size: dict_size.max(4096),
        uncomp_size,
    })
}

fn state_after_literal(state: usize) -> usize {
    if state < 4 {
        0
    } else if state < 10 {
        state - 3
    } else {
        state - 6
    }
}

fn state_after_match(state: usize) -> usize {
    if state < 7 { 7 } else { 10 }
}

fn state_after_rep(state: usize) -> usize {
    if state < 7 { 8 } else { 11 }
}

fn state_after_short_rep(state: usize) -> usize {
    if state < 7 { 9 } else { 11 }
}

fn len_to_pos_state(len: usize) -> usize {
    let l = len - MATCH_MIN_LEN;
    if l < NUM_LEN_TO_POS_STATES {
        l
    } else {
        NUM_LEN_TO_POS_STATES - 1
    }
}

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < 5 {
            return Err("LZMA stream truncated before range coder init bytes".to_string());
        }
        if data[0] != 0 {
            return Err(format!(
                "Invalid LZMA range coder leading byte 0x{:02x} (expected 0x00)",
                data[0]
            ));
        }
        let code = u32::from_be_bytes(data[1..5].try_into().unwrap());
        Ok(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < TOP_VALUE {
            self.range <<= 8;
            let byte = if self.pos < self.data.len() {
                let b = self.data[self.pos];
                self.pos += 1;
                b
            } else {
                0
            };
            self.code = (self.code << 8) | u32::from(byte);
        }
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> u32 {
        let p = u32::from(*prob);
        let bound = (self.range >> BIT_MODEL_TOTAL_BITS) * p;
        if self.code < bound {
            self.range = bound;
            *prob = (p + ((BIT_MODEL_TOTAL - p) >> NUM_MOVE_BITS)) as u16;
            self.normalize();
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *prob = (p - (p >> NUM_MOVE_BITS)) as u16;
            self.normalize();
            1
        }
    }

    fn decode_bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> u32 {
        let mut m = 1usize;
        for _ in 0..num_bits {
            let bit = self.decode_bit(&mut probs[m]) as usize;
            m = (m << 1) | bit;
        }
        (m - (1 << num_bits)) as u32
    }

    fn decode_reverse_bit_tree(&mut self, probs: &mut [u16], offset: usize, num_bits: usize) -> u32 {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[offset + m]);
            m = (m << 1) | (bit as usize);
            symbol |= bit << i;
        }
        symbol
    }

    fn decode_direct_bits(&mut self, num_bits: usize) -> u32 {
        let mut res = 0u32;
        for _ in 0..num_bits {
            self.range >>= 1;
            let t = self.code.wrapping_sub(self.range) >> 31;
            self.code = self.code.wrapping_sub(self.range & t.wrapping_sub(1));
            res = (res << 1) | (1 - t);
            self.normalize();
        }
        res
    }
}

struct LenCoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; NUM_POS_STATES_MAX],
    mid: [[u16; 8]; NUM_POS_STATES_MAX],
    high: [u16; 256],
}

impl LenCoder {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            mid: [[PROB_INIT; 8]; NUM_POS_STATES_MAX],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> usize {
        if rc.decode_bit(&mut self.choice) == 0 {
            rc.decode_bit_tree(&mut self.low[pos_state], 3) as usize
        } else if rc.decode_bit(&mut self.choice2) == 0 {
            8 + rc.decode_bit_tree(&mut self.mid[pos_state], 3) as usize
        } else {
            16 + rc.decode_bit_tree(&mut self.high, 8) as usize
        }
    }

    fn encode(&mut self, rc: &mut RangeEncoder, symbol: usize, pos_state: usize) {
        if symbol < 8 {
            rc.encode_bit(&mut self.choice, 0);
            rc.encode_bit_tree(&mut self.low[pos_state], 3, symbol as u32);
        } else if symbol < 16 {
            rc.encode_bit(&mut self.choice, 1);
            rc.encode_bit(&mut self.choice2, 0);
            rc.encode_bit_tree(&mut self.mid[pos_state], 3, (symbol - 8) as u32);
        } else {
            rc.encode_bit(&mut self.choice, 1);
            rc.encode_bit(&mut self.choice2, 1);
            rc.encode_bit_tree(&mut self.high, 8, (symbol - 16) as u32);
        }
    }
}

/// Decompress a standard LZMA-alone stream (`13-byte header + raw LZMA1 data`).
pub fn decode_lzma_alone(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    let props = parse_lzma_alone_header(data)?;
    if let Some(sz) = props.uncomp_size
        && sz > max_output as u64
    {
        return Err(format!(
            "LZMA uncompressed size {sz} exceeds limit {max_output}"
        ));
    }

    let mut rc = RangeDecoder::new(&data[13..])?;
    let mut is_match = [[PROB_INIT; NUM_POS_STATES_MAX]; NUM_STATES];
    let mut is_rep = [PROB_INIT; NUM_STATES];
    let mut is_rep_g0 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g1 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g2 = [PROB_INIT; NUM_STATES];
    let mut is_rep0_long = [[PROB_INIT; NUM_POS_STATES_MAX]; NUM_STATES];
    let mut pos_slot = [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES];
    let mut spec_pos = [PROB_INIT; NUM_FULL_DISTANCES - END_POS_MODEL_INDEX + 1];
    let mut align = [PROB_INIT; 1 << NUM_ALIGN_BITS];
    let mut len_dec = LenCoder::new();
    let mut rep_len_dec = LenCoder::new();
    let mut lit_probs = vec![PROB_INIT; 0x300usize << (props.lc + props.lp)];

    let pos_mask = (1usize << props.pb) - 1;
    let lp_mask = (1usize << props.lp) - 1;
    let lc = props.lc as usize;

    let mut out = match props.uncomp_size {
        Some(sz) => Vec::with_capacity(sz as usize),
        None => Vec::with_capacity(65536),
    };

    let mut state = 0usize;
    let mut rep0 = 0usize;
    let mut rep1 = 0usize;
    let mut rep2 = 0usize;
    let mut rep3 = 0usize;

    loop {
        if let Some(target) = props.uncomp_size
            && out.len() as u64 >= target
        {
            break;
        }
        let pos_state = out.len() & pos_mask;

        if rc.decode_bit(&mut is_match[state][pos_state]) == 0 {
            let prev_byte = out.last().copied().unwrap_or(0) as usize;
            let lit_state = ((out.len() & lp_mask) << lc) + (prev_byte >> (8 - lc));
            let probs = &mut lit_probs[lit_state * 0x300..(lit_state + 1) * 0x300];
            let mut symbol = 1usize;
            if state >= 7 {
                if rep0 >= out.len() {
                    return Err("LZMA literal match-byte reference out of bounds".to_string());
                }
                let mut match_byte = out[out.len() - 1 - rep0] as usize;
                while symbol < 0x100 {
                    let match_bit = (match_byte >> 7) & 1;
                    match_byte <<= 1;
                    let bit = rc.decode_bit(&mut probs[((1 + match_bit) << 8) + symbol]) as usize;
                    symbol = (symbol << 1) | bit;
                    if match_bit != bit {
                        break;
                    }
                }
            }
            while symbol < 0x100 {
                let bit = rc.decode_bit(&mut probs[symbol]) as usize;
                symbol = (symbol << 1) | bit;
            }
            if out.len() >= max_output {
                return Err(format!("LZMA output exceeded {max_output} bytes"));
            }
            out.push((symbol - 0x100) as u8);
            state = state_after_literal(state);
        } else {
            let len: usize;
            if rc.decode_bit(&mut is_rep[state]) == 1 {
                if rc.decode_bit(&mut is_rep_g0[state]) == 0 {
                    if rc.decode_bit(&mut is_rep0_long[state][pos_state]) == 0 {
                        state = state_after_short_rep(state);
                        if rep0 >= out.len() {
                            return Err("LZMA short-rep distance out of bounds".to_string());
                        }
                        if out.len() >= max_output {
                            return Err(format!("LZMA output exceeded {max_output} bytes"));
                        }
                        let b = out[out.len() - 1 - rep0];
                        out.push(b);
                        continue;
                    }
                } else {
                    let dist = if rc.decode_bit(&mut is_rep_g1[state]) == 0 {
                        rep1
                    } else {
                        let d = if rc.decode_bit(&mut is_rep_g2[state]) == 0 {
                            rep2
                        } else {
                            let d = rep3;
                            rep3 = rep2;
                            d
                        };
                        rep2 = rep1;
                        d
                    };
                    rep1 = rep0;
                    rep0 = dist;
                }
                len = rep_len_dec.decode(&mut rc, pos_state) + MATCH_MIN_LEN;
                state = state_after_rep(state);
            } else {
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                len = len_dec.decode(&mut rc, pos_state) + MATCH_MIN_LEN;
                state = state_after_match(state);
                let ps = rc.decode_bit_tree(&mut pos_slot[len_to_pos_state(len)], NUM_POS_SLOT_BITS)
                    as usize;
                if ps < START_POS_MODEL_INDEX {
                    rep0 = ps;
                } else {
                    let num_direct_bits = (ps >> 1) - 1;
                    let mut dist = (2 | (ps & 1)) << num_direct_bits;
                    if ps < END_POS_MODEL_INDEX {
                        let base = dist - ps;
                        dist += rc.decode_reverse_bit_tree(&mut spec_pos, base, num_direct_bits)
                            as usize;
                    } else {
                        dist += (rc.decode_direct_bits(num_direct_bits - NUM_ALIGN_BITS) as usize)
                            << NUM_ALIGN_BITS;
                        dist +=
                            rc.decode_reverse_bit_tree(&mut align, 0, NUM_ALIGN_BITS) as usize;
                        if dist == 0xFFFF_FFFF {
                            break;
                        }
                    }
                    rep0 = dist;
                }
            }

            if rep0 >= out.len() {
                return Err(format!(
                    "LZMA match distance {} exceeds decoded output {}",
                    rep0 + 1,
                    out.len()
                ));
            }
            if out.len() + len > max_output {
                return Err(format!("LZMA output exceeded {max_output} bytes"));
            }
            if let Some(target) = props.uncomp_size
                && (out.len() + len) as u64 > target
            {
                return Err("LZMA match overruns declared uncompressed size".to_string());
            }
            for _ in 0..len {
                let b = out[out.len() - 1 - rep0];
                out.push(b);
            }
        }
    }

    if let Some(target) = props.uncomp_size
        && out.len() as u64 != target
    {
        return Err(format!(
            "LZMA decoded {} bytes, expected {target}",
            out.len()
        ));
    }

    Ok(out)
}

struct RangeEncoder {
    out: Vec<u8>,
    low: u64,
    range: u32,
    cache_size: u64,
    cache: u8,
}

impl RangeEncoder {
    fn new(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            low: 0,
            range: 0xFFFF_FFFF,
            cache_size: 1,
            cache: 0,
        }
    }

    fn shift_low(&mut self) {
        let low_hi = (self.low >> 32) as u32;
        if low_hi != 0 || (self.low as u32) < 0xFF00_0000 {
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add(low_hi as u8));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low >> 24) & 0xFF) as u8;
        }
        self.cache_size += 1;
        self.low = u64::from((self.low as u32) << 8);
    }

    #[inline]
    fn encode_bit(&mut self, prob: &mut u16, bit: u32) {
        let p = u32::from(*prob);
        let bound = (self.range >> BIT_MODEL_TOTAL_BITS) * p;
        if bit == 0 {
            self.range = bound;
            *prob = (p + ((BIT_MODEL_TOTAL - p) >> NUM_MOVE_BITS)) as u16;
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
            *prob = (p - (p >> NUM_MOVE_BITS)) as u16;
        }
        if self.range < TOP_VALUE {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn encode_bit_tree(&mut self, probs: &mut [u16], num_bits: usize, symbol: u32) {
        let mut m = 1usize;
        for i in (0..num_bits).rev() {
            let bit = (symbol >> i) & 1;
            self.encode_bit(&mut probs[m], bit);
            m = (m << 1) | (bit as usize);
        }
    }

    fn encode_reverse_bit_tree(
        &mut self,
        probs: &mut [u16],
        offset: usize,
        num_bits: usize,
        mut symbol: u32,
    ) {
        let mut m = 1usize;
        for _ in 0..num_bits {
            let bit = symbol & 1;
            self.encode_bit(&mut probs[offset + m], bit);
            m = (m << 1) | (bit as usize);
            symbol >>= 1;
        }
    }

    fn encode_direct_bits(&mut self, val: u32, num_bits: usize) {
        for i in (0..num_bits).rev() {
            self.range >>= 1;
            if ((val >> i) & 1) != 0 {
                self.low += u64::from(self.range);
            }
            if self.range < TOP_VALUE {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

fn get_pos_slot(pos: usize) -> usize {
    if pos < 4 {
        return pos;
    }
    let msb = (usize::BITS - 1 - pos.leading_zeros()) as usize;
    (msb << 1) + ((pos >> (msb - 1)) & 1)
}

/// Compress `input` into a standard LZMA-alone stream (`lc=3, lp=0, pb=2`, 13-byte header).
///
/// Uses a fast 3-byte hash-chain matcher so ARM64 binaries compress cleanly in pure Rust
/// and decompress identically under Broadcom CFE's `LzmaDecodeProperties` & Python `lzma`.
pub fn encode_lzma_alone(input: &[u8]) -> Vec<u8> {
    const LC: usize = 3;
    const LP: usize = 0;
    const PB: usize = 2;
    const PROP_BYTE: u8 = ((PB * 5 + LP) * 9 + LC) as u8; // 0x5d
    const DICT_SIZE: u32 = 4 * 1024 * 1024;
    const HASH_BITS: usize = 16;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const MAX_CHAIN: usize = 16;

    let mut header = Vec::with_capacity(13 + input.len() / 2);
    header.push(PROP_BYTE);
    header.extend_from_slice(&DICT_SIZE.to_le_bytes());
    header.extend_from_slice(&(input.len() as u64).to_le_bytes());

    let mut rc = RangeEncoder::new(input.len() / 2 + 64);
    let mut is_match = [[PROB_INIT; NUM_POS_STATES_MAX]; NUM_STATES];
    let mut is_rep = [PROB_INIT; NUM_STATES];
    let mut is_rep_g0 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g1 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g2 = [PROB_INIT; NUM_STATES];
    let mut is_rep0_long = [[PROB_INIT; NUM_POS_STATES_MAX]; NUM_STATES];
    let mut pos_slot = [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES];
    let mut spec_pos = [PROB_INIT; NUM_FULL_DISTANCES - END_POS_MODEL_INDEX + 1];
    let mut align = [PROB_INIT; 1 << NUM_ALIGN_BITS];
    let mut len_enc = LenCoder::new();
    let mut rep_len_enc = LenCoder::new();
    let mut lit_probs = vec![PROB_INIT; 0x300usize << (LC + LP)];

    let pos_mask = (1usize << PB) - 1;
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; input.len()];
    let hash3 = |buf: &[u8], i: usize| -> usize {
        let v = (u32::from(buf[i]) << 16) | (u32::from(buf[i + 1]) << 8) | u32::from(buf[i + 2]);
        ((v.wrapping_mul(2_654_435_761)) >> (32 - HASH_BITS)) as usize
    };

    let mut state = 0usize;
    let mut reps = [0usize; 4];
    let mut i = 0usize;

    while i < input.len() {
        let pos_state = i & pos_mask;
        let max_len = (input.len() - i).min(MATCH_MAX_LEN);

        // 1. Check repeat distances first (high coding gain).
        let mut best_rep_idx = None;
        let mut best_rep_len = 0usize;
        if i > 0 && max_len >= MATCH_MIN_LEN {
            for (r_idx, &dist) in reps.iter().enumerate() {
                if dist < i {
                    let start = i - 1 - dist;
                    let mut mlen = 0usize;
                    while mlen < max_len && input[start + mlen] == input[i + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_rep_len {
                        best_rep_len = mlen;
                        best_rep_idx = Some(r_idx);
                    }
                }
            }
        }

        // 2. Check hash chain for normal match (length >= 3).
        let mut best_match_len = 0usize;
        let mut best_match_dist = 0usize;
        if i + 3 <= input.len() {
            let h = hash3(input, i);
            let mut cur = head[h];
            prev[i] = cur;
            head[h] = i as u32;

            let mut steps = 0usize;
            while cur != u32::MAX && steps < MAX_CHAIN {
                let c = cur as usize;
                let dist = i - c - 1;
                if dist >= DICT_SIZE as usize {
                    break;
                }
                if input[c] == input[i]
                    && input[c + 1] == input[i + 1]
                    && input[c + 2] == input[i + 2]
                {
                    let mut mlen = 3usize;
                    while mlen < max_len && input[c + mlen] == input[i + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_match_len {
                        best_match_len = mlen;
                        best_match_dist = dist;
                        if mlen == max_len {
                            break;
                        }
                    }
                }
                cur = prev[c];
                steps += 1;
            }
        }

        let insert_skipped = |from: usize, to: usize, head: &mut [u32], prev: &mut [u32]| {
            let end = to.min(input.len().saturating_sub(2));
            for p in from..end {
                let h = hash3(input, p);
                prev[p] = head[h];
                head[h] = p as u32;
            }
        };

        // Prefer rep match if >= 2 and competitive with normal match.
        if let Some(r_idx) = best_rep_idx
            && best_rep_len >= MATCH_MIN_LEN
            && best_rep_len + 1 >= best_match_len
        {
            rc.encode_bit(&mut is_match[state][pos_state], 1);
            rc.encode_bit(&mut is_rep[state], 1);
            if r_idx == 0 {
                rc.encode_bit(&mut is_rep_g0[state], 0);
                rc.encode_bit(&mut is_rep0_long[state][pos_state], 1);
            } else {
                rc.encode_bit(&mut is_rep_g0[state], 1);
                if r_idx == 1 {
                    rc.encode_bit(&mut is_rep_g1[state], 0);
                    reps.swap(0, 1);
                } else {
                    rc.encode_bit(&mut is_rep_g1[state], 1);
                    if r_idx == 2 {
                        rc.encode_bit(&mut is_rep_g2[state], 0);
                        let d = reps[2];
                        reps[2] = reps[1];
                        reps[1] = reps[0];
                        reps[0] = d;
                    } else {
                        rc.encode_bit(&mut is_rep_g2[state], 1);
                        let d = reps[3];
                        reps[3] = reps[2];
                        reps[2] = reps[1];
                        reps[1] = reps[0];
                        reps[0] = d;
                    }
                }
            }
            rep_len_enc.encode(&mut rc, best_rep_len - MATCH_MIN_LEN, pos_state);
            state = state_after_rep(state);
            insert_skipped(i + 1, i + best_rep_len, &mut head, &mut prev);
            i += best_rep_len;
        } else if best_match_len >= 3 {
            rc.encode_bit(&mut is_match[state][pos_state], 1);
            rc.encode_bit(&mut is_rep[state], 0);
            len_enc.encode(&mut rc, best_match_len - MATCH_MIN_LEN, pos_state);
            state = state_after_match(state);
            let ps = get_pos_slot(best_match_dist);
            rc.encode_bit_tree(
                &mut pos_slot[len_to_pos_state(best_match_len)],
                NUM_POS_SLOT_BITS,
                ps as u32,
            );
            if ps >= START_POS_MODEL_INDEX {
                let num_direct_bits = (ps >> 1) - 1;
                let base_val = (2 | (ps & 1)) << num_direct_bits;
                let rem = best_match_dist - base_val;
                if ps < END_POS_MODEL_INDEX {
                    rc.encode_reverse_bit_tree(
                        &mut spec_pos,
                        base_val - ps,
                        num_direct_bits,
                        rem as u32,
                    );
                } else {
                    rc.encode_direct_bits(
                        (rem >> NUM_ALIGN_BITS) as u32,
                        num_direct_bits - NUM_ALIGN_BITS,
                    );
                    rc.encode_reverse_bit_tree(
                        &mut align,
                        0,
                        NUM_ALIGN_BITS,
                        (rem & ((1 << NUM_ALIGN_BITS) - 1)) as u32,
                    );
                }
            }
            reps[3] = reps[2];
            reps[2] = reps[1];
            reps[1] = reps[0];
            reps[0] = best_match_dist;
            insert_skipped(i + 1, i + best_match_len, &mut head, &mut prev);
            i += best_match_len;
        } else if i > 0 && reps[0] < i && input[i - 1 - reps[0]] == input[i] {
            // Short rep (1-byte match at rep0).
            rc.encode_bit(&mut is_match[state][pos_state], 1);
            rc.encode_bit(&mut is_rep[state], 1);
            rc.encode_bit(&mut is_rep_g0[state], 0);
            rc.encode_bit(&mut is_rep0_long[state][pos_state], 0);
            state = state_after_short_rep(state);
            i += 1;
        } else {
            // Literal byte.
            rc.encode_bit(&mut is_match[state][pos_state], 0);
            let prev_byte = if i > 0 { input[i - 1] as usize } else { 0 };
            let lit_state = prev_byte >> (8 - LC);
            let probs = &mut lit_probs[lit_state * 0x300..(lit_state + 1) * 0x300];
            let cur_byte = input[i] as usize;
            let mut symbol = 1usize;
            if state >= 7 {
                let mut match_byte = input[i - 1 - reps[0]] as usize;
                let mut same = true;
                for shift in (0..8).rev() {
                    let bit = (cur_byte >> shift) & 1;
                    if same {
                        let mbit = (match_byte >> 7) & 1;
                        match_byte <<= 1;
                        rc.encode_bit(&mut probs[((1 + mbit) << 8) + symbol], bit as u32);
                        symbol = (symbol << 1) | bit;
                        if mbit != bit {
                            same = false;
                        }
                    } else {
                        rc.encode_bit(&mut probs[symbol], bit as u32);
                        symbol = (symbol << 1) | bit;
                    }
                }
            } else {
                for shift in (0..8).rev() {
                    let bit = (cur_byte >> shift) & 1;
                    rc.encode_bit(&mut probs[symbol], bit as u32);
                    symbol = (symbol << 1) | bit;
                }
            }
            state = state_after_literal(state);
            i += 1;
        }
    }

    let body = rc.finish();
    header.extend_from_slice(&body);
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_lzma_alone_varied_payloads() {
        let mut mixed = Vec::new();
        for i in 0u32..4096 {
            mixed.extend_from_slice(b"Broadcom BCM68580 Sony NSD-G3000T ");
            mixed.extend_from_slice(&i.to_le_bytes());
        }
        // Append pseudo-random incompressible data too.
        let mut x = 0x1234_5678u32;
        for _ in 0..4096 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            mixed.push((x >> 24) as u8);
        }

        for sample in [
            Vec::new(),
            b"A".to_vec(),
            b"hello world hello world hello world".to_vec(),
            vec![0x55u8; 8192],
            mixed,
        ] {
            let compressed = encode_lzma_alone(&sample);
            let props = parse_lzma_alone_header(&compressed).unwrap();
            assert_eq!(props.uncomp_size, Some(sample.len() as u64));
            let decoded = decode_lzma_alone(&compressed, 16 * 1024 * 1024).unwrap();
            assert_eq!(decoded, sample);
        }
    }
}
