use super::*;

/// Writes bits most significant first.
#[derive(Default)]
struct Writer {
    data: Vec<u8>,
    used: usize,
}

impl Writer {
    fn put(&mut self, width: u32, value: u32) {
        for bit in (0..width).rev() {
            if self.used.is_multiple_of(8) {
                self.data.push(0);
            }
            let last = self.data.len() - 1;
            self.data[last] |= ((value >> bit & 1) as u8) << (7 - self.used % 8);
            self.used += 1;
        }
    }
}

/// A complete code over the symbols that occur: some have one bit less than
/// the others.
fn lengths(used: &[bool]) -> Vec<u8> {
    let count = used.iter().filter(|used| **used).count();
    let long = count.next_power_of_two().trailing_zeros() as u8;
    let mut short = count.next_power_of_two() - count;
    used.iter()
        .map(|used| match used {
            false => 0,
            true if short > 0 => {
                short -= 1;
                long - 1
            }
            true => long,
        })
        .collect()
}

fn codes(lengths: &[u8]) -> Vec<u32> {
    let mut code = 0;
    let mut out = vec![0; lengths.len()];
    for length in 1..=16 {
        for (symbol, l) in lengths.iter().enumerate() {
            if *l == length {
                out[symbol] = code;
                code += 1;
            }
        }
        code <<= 1;
    }
    out
}

struct Code {
    lengths: Vec<u8>,
    codes: Vec<u32>,
}

impl Code {
    fn new(symbols: usize, occurring: &[usize]) -> (Self, Option<usize>) {
        let mut used = vec![false; symbols];
        occurring.iter().for_each(|symbol| used[*symbol] = true);
        let count = used.iter().filter(|used| **used).count();
        let single = (count < 2).then(|| occurring.first().copied().unwrap_or(0));
        let lengths = if single.is_some() {
            vec![0; symbols]
        } else {
            lengths(&used)
        };
        let codes = codes(&lengths);
        (Self { lengths, codes }, single)
    }

    fn put(&self, out: &mut Writer, symbol: usize) {
        out.put(self.lengths[symbol].into(), self.codes[symbol]);
    }
}

fn put_lengths(out: &mut Writer, code: &Code, single: Option<usize>, width: u32, special: bool) {
    if let Some(symbol) = single {
        out.put(width, 0);
        out.put(width, symbol as u32);
        return;
    }
    let number = code.lengths.iter().rposition(|l| *l != 0).unwrap() + 1;
    out.put(width, number as u32);
    let mut index = 0;
    while index < number {
        let length = u32::from(code.lengths[index]);
        if length < 7 {
            out.put(3, length);
        } else {
            out.put(length - 3, ((1 << (length - 4)) - 1) << 1);
        }
        index += 1;
        if special && index == 3 {
            let zeros = code.lengths[3..]
                .iter()
                .take(3)
                .take_while(|l| **l == 0)
                .count();
            out.put(2, zeros as u32);
            index += zeros;
        }
    }
}

enum Token {
    Byte(u8),
    Match { length: usize, distance: usize },
}

/// Greedy matching against the last place where three bytes occurred.
fn tokens(data: &[u8], window: usize) -> Vec<Token> {
    let mut seen = std::collections::HashMap::new();
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let found = data.get(at..at + 3).and_then(|key| seen.insert(key, at));
        let length = found.filter(|from| at - from <= window).map_or(0, |from| {
            (0..MAX_MATCH.min(data.len() - at))
                .take_while(|n| data[from + n] == data[at + n])
                .count()
        });
        match found {
            Some(from) if length >= MIN_MATCH => {
                out.push(Token::Match {
                    length,
                    distance: at - from,
                });
                at += length;
            }
            _ => {
                out.push(Token::Byte(data[at]));
                at += 1;
            }
        }
    }
    out
}

fn class(distance: usize) -> usize {
    (usize::BITS - (distance - 1).leading_zeros()) as usize
}

fn compress(data: &[u8], tiano: bool, block: usize) -> Vec<u8> {
    let width = if tiano { 5 } else { 4 };
    let window = if tiano { 1 << 19 } else { 1 << 13 };
    let mut out = Writer::default();
    for tokens in tokens(data, window).chunks(block) {
        let symbol = |token: &Token| match token {
            Token::Byte(byte) => usize::from(*byte),
            Token::Match { length, .. } => 256 + length - MIN_MATCH,
        };
        let (chars, one_char) = Code::new(CHARS, &tokens.iter().map(symbol).collect::<Vec<_>>());
        let classes: Vec<_> = tokens
            .iter()
            .filter_map(|token| match token {
                Token::Match { distance, .. } => Some(class(*distance)),
                Token::Byte(_) => None,
            })
            .collect();
        let (positions, one_position) = Code::new(POSITIONS, &classes);

        // The lengths of the char set, as symbols of the extra set.
        let mut described = Vec::new();
        if one_char.is_none() {
            let number = chars.lengths.iter().rposition(|l| *l != 0).unwrap() + 1;
            let mut index = 0;
            while index < number {
                let zeros = chars.lengths[index..number]
                    .iter()
                    .take_while(|l| **l == 0)
                    .count();
                if zeros == 0 {
                    described.push((usize::from(chars.lengths[index]) + 2, 0, 0));
                    index += 1;
                } else if zeros >= 20 {
                    described.push((2, 9, zeros as u32 - 20));
                    index += zeros;
                } else if zeros >= 3 {
                    let run = zeros.min(18);
                    described.push((1, 4, run as u32 - 3));
                    index += run;
                } else {
                    described.push((0, 0, 0));
                    index += 1;
                }
            }
        }
        let (extra, one_extra) =
            Code::new(EXTRAS, &described.iter().map(|d| d.0).collect::<Vec<_>>());

        out.put(16, tokens.len() as u32);
        put_lengths(&mut out, &extra, one_extra, 5, true);
        match one_char {
            Some(symbol) => {
                out.put(9, 0);
                out.put(9, symbol as u32);
            }
            None => {
                let number = chars.lengths.iter().rposition(|l| *l != 0).unwrap() + 1;
                out.put(9, number as u32);
                for (symbol, bits, value) in described {
                    extra.put(&mut out, symbol);
                    out.put(bits, value);
                }
            }
        }
        put_lengths(&mut out, &positions, one_position, width, false);
        for token in tokens {
            chars.put(&mut out, symbol(token));
            if let Token::Match { distance, .. } = token {
                let class = class(*distance);
                positions.put(&mut out, class);
                if class > 1 {
                    out.put(
                        class as u32 - 1,
                        (*distance - 1 - (1 << (class - 1))) as u32,
                    );
                }
            }
        }
    }
    let mut packed = (out.data.len() as u32).to_le_bytes().to_vec();
    packed.extend((data.len() as u32).to_le_bytes());
    packed.extend(out.data);
    packed
}

fn sample() -> Vec<u8> {
    let mut data: Vec<u8> = (0..30_000_u32)
        .flat_map(|n| (n.wrapping_mul(2_654_435_761) >> 11).to_le_bytes())
        .take(40_000)
        .collect();
    data.extend(b"firmware volume ".repeat(3000));
    data.extend_from_within(100..30_000);
    data.extend([0; 5000]);
    data
}

#[test]
fn both_methods_give_back_what_was_compressed() {
    let data = sample();
    for tiano in [false, true] {
        for block in [1, 2, 300, 30_000] {
            let data = &data[..if block < 10 { 500 } else { data.len() }];
            let packed = compress(data, tiano, block);
            assert_eq!(decompress(&packed, data.len(), tiano).unwrap(), data);
        }
    }
    for data in [&b""[..], b"a", b"aaaaaaaaaaaaaaaa"] {
        let packed = compress(data, false, 100);
        assert_eq!(decompress(&packed, 100, false).unwrap(), data);
    }
}

#[test]
fn damaged_streams_are_errors() {
    let data = sample();
    let packed = compress(&data, false, 1000);
    let code = |input: &[u8], cap| decompress(input, cap, false).unwrap_err().code;
    assert_eq!(code(&packed, data.len() - 1), crate::Code::SectionBudget);
    assert_eq!(
        code(&packed[..packed.len() - 1], 1 << 20),
        crate::Code::Truncated
    );
    // A header that promises more than the stream holds.
    let mut long = packed.clone();
    long[4..8].copy_from_slice(&(data.len() as u32 + 1000).to_le_bytes());
    assert_eq!(code(&long, 1 << 20), crate::Code::DecompressionFailed);
    let empty_block = [2, 0, 0, 0, 9, 0, 0, 0, 0, 0];
    assert_eq!(code(&empty_block, 100), crate::Code::DecompressionFailed);
    let mut seed = 0x2545_f491_u32;
    for _ in 0..600 {
        let mut damaged = packed.clone();
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let at = seed as usize % damaged.len().min(600);
        damaged[at] ^= (seed >> 24) as u8 | 1;
        let _ = decompress(&damaged, 1 << 18, seed & 1 == 0);
    }
}
