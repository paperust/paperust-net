#![no_main]

use libfuzzer_sys::fuzz_target;
use paperust_net::sntp::{EARLIEST, LATEST, Rejected, parse, request};

// The SNTP answer: arbitrary bytes as a datagram for a nonce the first eight bytes give. An
// answer taken is in the range of times; an answer built from the bytes with every check met
// gives the time it carries, and our own request is never taken as an answer.
fuzz_target!(|data: &[u8]| {
    let Some((nonce, packet)) = data.split_first_chunk::<8>() else { return };
    if let Ok(ms) = parse(packet, *nonce) {
        assert!((EARLIEST * 1000..LATEST * 1000).contains(&ms));
        assert_eq!(packet.get(24..32), Some(&nonce[..]));
    }
    assert!(parse(&request(*nonce), *nonce).is_err());

    let mut answer = [0u8; 48];
    let take = packet.len().min(48);
    answer[..take].copy_from_slice(&packet[..take]);
    let (leap, version) = (answer[0] >> 6 & 1, answer[0] >> 3 & 3);
    answer[0] = leap << 6 | (version + 1) << 3 | 4;
    answer[1] = answer[1] % 15 + 1;
    answer[24..32].copy_from_slice(nonce);
    let span = (LATEST - EARLIEST) as u64;
    let unix = EARLIEST as u64 + u64::from(u32::from_be_bytes(answer[40..44].try_into().unwrap())) % span;
    let ntp = (unix + 2_208_988_800) as u32;
    answer[40..44].copy_from_slice(&ntp.to_be_bytes());
    // Seconds 0 with fraction 0 is no time; in era 1 it is 2036-02-07.
    let fraction = u32::from_be_bytes(answer[44..48].try_into().unwrap()) | u32::from(ntp == 0);
    answer[44..48].copy_from_slice(&fraction.to_be_bytes());
    let expected = unix as i64 * 1000 + ((i64::from(fraction) * 1000) >> 32);
    assert_eq!(parse(&answer, *nonce), Ok(expected));
    let mut other = *nonce;
    other[7] ^= 1;
    assert_eq!(parse(&answer, other), Err(Rejected::Origin));
});
