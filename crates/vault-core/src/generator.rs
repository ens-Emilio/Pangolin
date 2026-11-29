use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";
const AMBIGUOUS: &[u8] = b"0O1lI";

const WORDLIST: &[&str] = &[
    "amber", "anchor", "apple", "arctic", "arrow", "atlas", "aurora", "autumn",
    "bamboo", "beacon", "breeze", "bridge", "bronze", "canyon", "carbon", "castle",
    "cedar", "cipher", "cloud", "cobalt", "comet", "compass", "coral", "cosmos",
    "crimson", "crystal", "cypress", "dagger", "dawn", "delta", "desert", "diamond",
    "dolphin", "dragon", "echo", "eclipse", "emerald", "ember", "falcon", "feather",
    "fjord", "flint", "forest", "fortress", "fossil", "frost", "galaxy", "garden",
    "glacier", "granite", "griffin", "harbor", "harvest", "haven", "horizon", "island",
    "ivory", "jasper", "journey", "jungle", "kestrel", "kingdom", "lagoon", "lantern",
    "laurel", "legend", "lemon", "leopard", "liberty", "lotus", "lunar", "magnet",
    "maple", "marble", "meadow", "mercury", "meteor", "mirage", "monarch", "monsoon",
    "mosaic", "mountain", "nebula", "nectar", "nimbus", "nomad", "oak", "oasis",
    "obsidian", "ocean", "olive", "onyx", "opal", "oracle", "orbit", "orchid",
    "osprey", "panther", "paradox", "pebble", "pelican", "pendulum", "pepper", "phantom",
    "phoenix", "pillar", "pine", "pioneer", "planet", "prism", "pulsar", "quartz",
    "quiver", "radian", "ranger", "raven", "redwood", "reef", "relic", "ridge",
    "ripple", "river", "rocket", "ruby", "saffron", "sapphire", "saturn", "scarlet",
    "scepter", "scroll", "sequoia", "shadow", "shield", "sierra", "signal", "silver",
    "solstice", "sonic", "sparrow", "spectrum", "sphinx", "spiral", "spruce", "starlight",
    "stellar", "storm", "summit", "sundial", "sunrise", "sunset", "talon", "temple",
    "terra", "thistle", "thunder", "tiger", "timber", "titan", "topaz", "torch",
    "torrent", "trail", "trident", "tundra", "tunnel", "umbra", "unicorn", "valley",
    "vanguard", "vector", "velvet", "vertex", "voyager", "walnut", "warden", "wave",
    "whisper", "willow", "winter", "wolf", "zenith", "zephyr", "zinc", "zodiac",
];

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
    let words: Vec<&str> = (0..word_count)
        .map(|_| WORDLIST[OsRng.gen_range(0..WORDLIST.len())])
        .collect();
    Ok(words.join(separator))
}
