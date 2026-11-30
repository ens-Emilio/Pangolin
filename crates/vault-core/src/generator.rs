use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";
const AMBIGUOUS: &[u8] = b"0O1lI";

const WORDLIST: &str = include_str!("../wordlists/english.txt");
pub const DEFAULT_PASSPHRASE_WORDS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        }
    }
}

pub fn generate_password(opts: &PasswordOptions) -> Result<String> {
    if opts.length < 4 || opts.length > 256 {
        return Err(VaultError::Generator("length must be between 4 and 256".into()));
    }

    let filter = |set: &[u8]| -> Vec<u8> {
        set.iter()
            .copied()
            .filter(|b| !opts.exclude_ambiguous || !AMBIGUOUS.contains(b))
            .collect()
    };

    let mut groups = Vec::new();
    if opts.lowercase {
        groups.push(filter(LOWERCASE));
    }
    if opts.uppercase {
        groups.push(filter(UPPERCASE));
    }
    if opts.digits {
        groups.push(filter(DIGITS));
    }
    if opts.symbols {
        groups.push(filter(SYMBOLS));
    }

    if groups.is_empty() {
        return Err(VaultError::Generator("at least one character class must be enabled".into()));
    }
    if opts.length < groups.len() {
        return Err(VaultError::Generator("length smaller than enabled character classes".into()));
    }

    let mut pool: Vec<u8> = groups.iter().flat_map(|g| g.iter().copied()).collect();
    let mut chars: Vec<u8> = Vec::with_capacity(opts.length);

    for group in &groups {
        let idx = OsRng.gen_range(0..group.len());
        chars.push(group[idx]);
    }
    while chars.len() < opts.length {
        let idx = OsRng.gen_range(0..pool.len());
        chars.push(pool[idx]);
    }

    chars.shuffle(&mut OsRng);
    pool.clear();
    String::from_utf8(chars).map_err(|_| VaultError::Generator("utf8 error".into()))
}

pub fn generate_passphrase(word_count: usize, separator: &str) -> Result<String> {
    if !(3..=16).contains(&word_count) {
        return Err(VaultError::Generator("word_count must be between 3 and 16".into()));
    }
    let wordlist: Vec<_> = WORDLIST.lines().collect();
    let words: Vec<&str> = (0..word_count)
        .map(|_| wordlist[OsRng.gen_range(0..wordlist.len())])
        .collect();
    Ok(words.join(separator))
}
