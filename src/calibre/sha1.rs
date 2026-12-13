//! SHA-1 (FIPS 180-4) for the password answer of the handshake: Calibre checks
//! `hex(sha1(password + passwordChallenge))`. The workspace has no hash crate, and SHA-1 is
//! only a challenge-response here, not a security boundary of its own.

/// The SHA-1 digest of `data`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let mut tail = Vec::with_capacity(128);
    let full = data.len() - data.len() % 64;
    tail.extend_from_slice(data.get(full..).unwrap_or_default());
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&bit_len.to_be_bytes());

    let blocks = data.get(..full).unwrap_or_default().as_chunks::<64>().0.iter().chain(tail.as_chunks::<64>().0);
    for block in blocks {
        compress(&mut h, block);
    }

    let mut out = [0u8; 20];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        dst.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Lowercase hex of `sha1(data)`, as Python's `hexdigest`.
pub fn sha1_hex(data: &[u8]) -> String {
    sha1(data).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One 64-byte block.
fn compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (i, word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..20 => ((b & c) | (!b & d), 0x5A82_7999),
            20..40 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..60 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    for (state, value) in h.iter_mut().zip([a, b, c, d, e]) {
        *state = state.wrapping_add(value);
    }
}
