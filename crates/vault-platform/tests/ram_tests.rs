//! AC-1: the `/proc/meminfo` pre-flight guard passes only when `MemAvailable >= required +
//! 768 MiB`, is driven through an injectable source for deterministic low-RAM simulation, never
//! panics or reads unboundedly on hostile input, fails closed, and gives a non-technical reason
//! (`REL-SAFE-001`, `ACC-RAM-01` unit level)

use std::io::{self, Cursor, Read};

use vault_platform::{
    check_available_ram, mem_available, parse_mem_available, MemInfoSource, PlatformError,
    ProcMemInfo, HEADROOM_BYTES, MAX_MEMINFO_LEN, MAX_MEMINFO_LINE_LEN,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Fixed meminfo text, as a host would serve it
struct Text(Vec<u8>);

impl MemInfoSource for Text {
    type Reader = Cursor<Vec<u8>>;

    fn open(&self) -> io::Result<Self::Reader> {
        Ok(Cursor::new(self.0.clone()))
    }
}

/// A source that never ends
struct Endless;

impl MemInfoSource for Endless {
    type Reader = io::Repeat;

    fn open(&self) -> io::Result<io::Repeat> {
        Ok(io::repeat(b'M'))
    }
}

/// A source that cannot be opened
struct Unopenable;

impl MemInfoSource for Unopenable {
    type Reader = io::Empty;

    fn open(&self) -> io::Result<io::Empty> {
        Err(io::Error::from_raw_os_error(libc::EACCES))
    }
}

/// A source that serves a valid prefix, then fails mid-read
struct BrokenRead;

impl MemInfoSource for BrokenRead {
    type Reader = io::Chain<Cursor<Vec<u8>>, Failing>;

    fn open(&self) -> io::Result<Self::Reader> {
        Ok(Cursor::new(meminfo(8 * GIB / 1024)).chain(Failing))
    }
}

struct Failing;

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

/// Realistic meminfo with `MemAvailable` set to `kib`
fn meminfo(kib: u64) -> Vec<u8> {
    format!(
        "MemTotal:       16000000 kB\n\
         MemFree:         1234567 kB\n\
         MemAvailable:   {kib:>8} kB\n\
         Buffers:          123456 kB\n\
         Cached:          2345678 kB\n\
         SwapTotal:       4194300 kB\n\
         HugePages_Total:       0\n\
         Hugepagesize:       2048 kB\n"
    )
    .into_bytes()
}

/// The same text without a `MemAvailable` line, as kernels before 3.14 serve it
fn meminfo_pre_3_14() -> Vec<u8> {
    b"MemTotal:       16000000 kB\nMemFree:         1234567 kB\nBuffers:          123456 kB\n\
      Cached:          2345678 kB\n"
        .to_vec()
}

fn source_with(kib: u64) -> Text {
    Text(meminfo(kib))
}

/// A reason a user can read: no figures, units, parameters, algorithms or file names
fn assert_non_technical(err: &PlatformError) {
    let text = err.to_string();
    assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
    for word in [
        "MemAvailable",
        "meminfo",
        "/proc",
        "kB",
        "KiB",
        "MiB",
        "GiB",
        "KDF",
        "Argon",
        "headroom",
    ] {
        assert!(!text.contains(word), "{text:?} mentions {word}");
    }
    assert!(text.contains("memory"), "{text}");
}

#[test]
fn simulated_low_ram_blocks_derivation_with_a_plain_reason() {
    // A 1 GiB KDF on a host with only 1 GiB free: short by the whole headroom
    let err = check_available_ram(&source_with(GIB / 1024), GIB).unwrap_err();
    assert!(matches!(err, PlatformError::InsufficientMemory), "{err:?}");
    assert_non_technical(&err);
    assert!(err.to_string().contains("Not enough free memory"));
}

#[test]
fn threshold_is_required_plus_768_mib_inclusive() {
    assert_eq!(HEADROOM_BYTES, 768 * MIB);
    let required = GIB + 19 * MIB;
    let exact_kib = (required + HEADROOM_BYTES) / 1024;

    check_available_ram(&source_with(exact_kib), required).unwrap();
    check_available_ram(&source_with(exact_kib + 1), required).unwrap();
    assert!(matches!(
        check_available_ram(&source_with(exact_kib - 1), required),
        Err(PlatformError::InsufficientMemory)
    ));
}

#[test]
fn headroom_applies_even_with_nothing_required() {
    check_available_ram(&source_with(768 * 1024), 0).unwrap();
    assert!(matches!(
        check_available_ram(&source_with(768 * 1024 - 1), 0),
        Err(PlatformError::InsufficientMemory)
    ));
}

#[test]
fn requirement_that_overflows_is_never_met() {
    let most_kib = u64::MAX / 1024;
    assert!(matches!(
        check_available_ram(&source_with(most_kib), u64::MAX - HEADROOM_BYTES + 1),
        Err(PlatformError::InsufficientMemory)
    ));
    // The largest requirement that does not overflow is still compared normally
    assert!(matches!(
        check_available_ram(&source_with(most_kib), u64::MAX - HEADROOM_BYTES),
        Err(PlatformError::InsufficientMemory)
    ));
}

#[test]
fn missing_mem_available_fails_closed_with_a_plain_reason() {
    let err = check_available_ram(&Text(meminfo_pre_3_14()), 0).unwrap_err();
    assert!(matches!(err, PlatformError::MemoryUnverifiable), "{err:?}");
    assert_non_technical(&err);
}

#[test]
fn unreadable_sources_fail_closed() {
    for err in [
        check_available_ram(&Unopenable, 0).unwrap_err(),
        check_available_ram(&BrokenRead, 0).unwrap_err(),
        check_available_ram(&Text(Vec::new()), 0).unwrap_err(),
    ] {
        assert!(matches!(err, PlatformError::MemoryUnverifiable), "{err:?}");
    }
}

#[test]
fn endless_source_is_cut_off_and_fails_closed() {
    assert!(matches!(
        mem_available(&Endless),
        Err(PlatformError::MemoryUnverifiable)
    ));
}

#[test]
fn value_is_kib_converted_to_bytes() {
    assert_eq!(
        parse_mem_available(&meminfo(5_657_052)),
        Some(5_657_052 * 1024)
    );
    assert_eq!(parse_mem_available(b"MemAvailable: 0 kB"), Some(0));
    // Without a trailing newline, and with the widest kernel padding
    assert_eq!(
        parse_mem_available(b"MemAvailable:          7 kB"),
        Some(7 * 1024)
    );
}

#[test]
fn largest_value_whose_bytes_fit_in_u64_is_accepted() {
    let most_kib = u64::MAX / 1024;
    let line = format!("MemAvailable: {most_kib} kB\n");
    assert_eq!(parse_mem_available(line.as_bytes()), Some(most_kib * 1024));

    let line = format!("MemAvailable: {} kB\n", most_kib + 1);
    assert_eq!(parse_mem_available(line.as_bytes()), None);
}

#[test]
fn malformed_mem_available_lines_are_refused() {
    let hostile: &[&[u8]] = &[
        b"MemAvailable: -5 kB",
        b"MemAvailable: +5 kB",
        b"MemAvailable: 5",
        b"MemAvailable: 5 ",
        b"MemAvailable: 5 MB",
        b"MemAvailable: 5 kb",
        b"MemAvailable: 5 kB extra",
        b"MemAvailable: 5  kB",
        b"MemAvailable: 5kB",
        b"MemAvailable:5 kB",
        b"MemAvailable:\t5 kB",
        b"MemAvailable: \t5 kB",
        b"MemAvailable: 0x10 kB",
        b"MemAvailable: 5.0 kB",
        b"MemAvailable: 5,000 kB",
        b"MemAvailable: 1e9 kB",
        b"MemAvailable:  kB",
        b"MemAvailable:",
        b"MemAvailable: ",
        b"MemAvailable: 5 kB\r",
        b"MemAvailable: 5 kB\0",
        b"MemAvailable: 5\0 kB",
        "MemAvailable: \u{FF15} kB".as_bytes(),
        b"MemAvailable: \xff kB",
        b"MemAvailable: 000000000000000000005 kB",
        b"MemAvailable: 99999999999999999999 kB",
        b"MemAvailable: 999999999999999999999999 kB",
    ];
    for line in hostile {
        let mut text = meminfo_pre_3_14();
        text.extend_from_slice(line);
        text.push(b'\n');
        assert_eq!(
            parse_mem_available(&text),
            None,
            "accepted {:?}",
            String::from_utf8_lossy(line)
        );
        assert!(matches!(
            check_available_ram(&Text(text), 0),
            Err(PlatformError::MemoryUnverifiable)
        ));
    }
}

#[test]
fn lookalike_keys_are_not_mem_available() {
    for line in [
        "memavailable: 5 kB",
        " MemAvailable: 5 kB",
        "MemAvailable : 5 kB",
        "XMemAvailable: 5 kB",
        "MemAvail: 5 kB",
    ] {
        let text = format!("MemFree: 1 kB\n{line}\n");
        assert_eq!(parse_mem_available(text.as_bytes()), None, "{line}");
    }
}

#[test]
fn duplicate_mem_available_is_refused_not_resolved() {
    // Appended text must not be able to override the kernel's value
    let mut text = meminfo(1024);
    text.extend_from_slice(b"MemAvailable:   99999999 kB\n");
    assert_eq!(parse_mem_available(&text), None);

    let mut same = meminfo(1024);
    same.extend_from_slice(b"MemAvailable:       1024 kB\n");
    assert_eq!(parse_mem_available(&same), None);
}

#[test]
fn unrelated_garbage_lines_are_ignored() {
    let mut text = b"\xff\xfe binary \x00 junk\nNot: a field\r\n\n\n".to_vec();
    text.extend_from_slice(&meminfo(4096));
    text.extend_from_slice(b"Trailing:\tstuff\x7f");
    assert_eq!(parse_mem_available(&text), Some(4096 * 1024));
}

#[test]
fn line_length_is_bounded() {
    // A field padded to exactly the limit still parses
    let line = format!(
        "MemAvailable:{:>width$} kB",
        5,
        width = MAX_MEMINFO_LINE_LEN - "MemAvailable:".len() - " kB".len()
    );
    assert_eq!(line.len(), MAX_MEMINFO_LINE_LEN);
    assert_eq!(parse_mem_available(line.as_bytes()), Some(5 * 1024));

    // One byte more is refused
    let line = line.replacen("MemAvailable:", "MemAvailable: ", 1);
    assert_eq!(line.len(), MAX_MEMINFO_LINE_LEN + 1);
    assert_eq!(parse_mem_available(line.as_bytes()), None);

    // So is any overlong line, even one unrelated to MemAvailable
    let mut text = vec![b'X'; MAX_MEMINFO_LINE_LEN + 1];
    text.push(b'\n');
    text.extend_from_slice(&meminfo(4096));
    assert_eq!(parse_mem_available(&text), None);
}

#[test]
fn total_length_is_bounded() {
    // Short lines adding up to exactly the limit still parse
    let mut text = meminfo(4096);
    while text.len() + 2 <= MAX_MEMINFO_LEN {
        text.extend_from_slice(b"x\n");
    }
    text.resize(MAX_MEMINFO_LEN, b'\n');
    assert_eq!(parse_mem_available(&text), Some(4096 * 1024));
    assert!(mem_available(&Text(text.clone())).is_ok());

    // One byte more fails, both parsed directly and read through a source
    text.push(b'\n');
    assert_eq!(parse_mem_available(&text), None);
    assert!(matches!(
        mem_available(&Text(text)),
        Err(PlatformError::MemoryUnverifiable)
    ));
}

#[test]
fn mutated_meminfo_never_panics() {
    // Deterministic xorshift: byte flips, truncations and splices over a valid file
    let base = meminfo(5_657_052);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut parsed = 0;
    for _ in 0..20_000 {
        let mut text = base.clone();
        let len = text.len() as u64;
        match next() % 4 {
            0 => {
                let at = (next() % len) as usize;
                text[at] = next() as u8;
            }
            1 => text.truncate((next() % len) as usize),
            2 => {
                let at = (next() % len) as usize;
                let noise: Vec<u8> = (0..next() % 64).map(|_| next() as u8).collect();
                text.splice(at..at, noise);
            }
            _ => {
                for _ in 0..8 {
                    let at = (next() % len) as usize;
                    text[at] = b"0123456789 kB:\n-"[(next() % 16) as usize];
                }
            }
        }
        if let Some(bytes) = parse_mem_available(&text) {
            assert_eq!(bytes % 1024, 0);
            parsed += 1;
        }
    }
    // Mutations away from the MemAvailable line leave it parseable
    assert!(parsed > 0);
}

#[test]
fn host_proc_meminfo_parses() {
    let available = mem_available(&ProcMemInfo).unwrap();
    assert!(available > 0);
    assert_eq!(available % 1024, 0);

    // `MemTotal` read independently bounds it
    let text = std::fs::read_to_string("/proc/meminfo").unwrap();
    let total_kib: u64 = text
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.trim().strip_suffix(" kB"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(available <= total_kib * 1024);
}
