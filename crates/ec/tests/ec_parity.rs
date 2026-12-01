// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! EC parity against the classic v21.2.0 oracle `testdata/ec-parity/` (generator `gen.sh`, spec
//! doc/spec/ec-parity.md 15): for admitted pools, encode reproduces the shard bytes a classic primary stored, and
//! every loss the code can repair rebuilds those bytes.

use ec::EcProfile;
use ec::clay::ClayCodec;
use ec::gate::literal_placement;
use ec::{Code, EcFacts, EcMode, PoolEcInput, Verdict, evaluate};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ec-parity")
}

/// xorshift32 object pattern of gen.sh (as crates/ec/tests/frozen_clay.rs).
fn pattern(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// `hash ... shard<N>` lines -> shard -> hash.
fn sha_file(path: &PathBuf) -> BTreeMap<usize, String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let s = w.last()?.strip_prefix("shard")?.parse().ok()?;
            Some((s, w[0].to_string()))
        })
        .collect()
}

/// One oracle pool (`pools/<name>/`).
struct Pool {
    name: &'static str,
    profile: BTreeMap<String, String>,
    object: Vec<u8>,
    stripe_width: u32,
    size: u32,
    /// shard -> raw bytes (shards <= 16 KiB only)
    shards: BTreeMap<usize, Vec<u8>>,
    /// shard -> sha256 of the whole shard
    sha: BTreeMap<usize, String>,
}

fn pool(name: &'static str) -> Pool {
    let d = dir().join("pools").join(name);
    let rd = |f: &str| std::fs::read_to_string(d.join(f)).unwrap();
    let profile = rd("profile")
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let meta: Vec<u64> = rd("meta")
        .split_whitespace()
        .map(|x| x.parse().unwrap())
        .collect();
    let acting = rd("acting");
    let size = acting.split_whitespace().nth(1).unwrap().split(',').count() as u32;
    let sha = sha_file(&d.join("sha256"));
    let shards = sha
        .keys()
        .filter_map(|s| Some((*s, std::fs::read(d.join(format!("shard{s}"))).ok()?)))
        .collect();
    Pool {
        name,
        profile,
        object: pattern(meta[1] as usize, meta[0] as u32),
        stripe_width: meta[2] as u32,
        size,
        shards,
        sha,
    }
}

impl Pool {
    fn input(&self, min_size: u32) -> PoolEcInput<'_> {
        PoolEcInput {
            size: self.size,
            min_size,
            stripe_width: self.stripe_width,
            profile: Some(&self.profile),
            ..Default::default()
        }
    }

    /// Gate verdict of the legacy (append-only) pool with min_size k+1 capped at size.
    fn facts(&self) -> EcFacts {
        let k = match evaluate(&self.input(self.size)) {
            Verdict::Supported(f) => f.k,
            Verdict::Unsupported(r) => panic!("{}: gate refuses: {r}", self.name),
        };
        match evaluate(&self.input((k + 1).min(self.size))) {
            Verdict::Supported(f) => f,
            Verdict::Unsupported(r) => panic!("{}: gate refuses: {r}", self.name),
        }
    }

    /// The k client data regions (chunk r of every stripe, concatenated; object zero padded to whole stripes).
    fn data(&self, k: usize, chunk: usize) -> Vec<Vec<u8>> {
        let sw = self.stripe_width as usize;
        let mut obj = self.object.clone();
        obj.resize(obj.len().div_ceil(sw) * sw, 0);
        (0..k)
            .map(|r| {
                obj.chunks(sw)
                    .flat_map(|st| st[r * chunk..(r + 1) * chunk].iter().copied())
                    .collect()
            })
            .collect()
    }

    fn matches(&self, shard: usize, bytes: &[u8]) -> bool {
        match self.shards.get(&shard) {
            Some(b) => b == bytes,
            None => self.sha.get(&shard) == Some(&sha(bytes)),
        }
    }
}

/// Code of a served pool (as the primary role builds it, incl. the classic literal placement).
fn code_of(f: &EcFacts) -> Code {
    let mut c = Code::from_profile(&f.profile).unwrap();
    c.set_chunk(f.chunk_size as usize);
    if literal_placement(
        f.plugin.name(),
        f.mode == EcMode::Optimized,
        &f.chunk_mapping,
    ) {
        c = c.placed(&f.chunk_mapping).unwrap();
    }
    c
}

/// Raw chunk regions of an encode of `data` (data then parity).
fn encode(code: &Code, data: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let len = data[0].len();
    let mut parity = vec![vec![0u8; len]; code.m()];
    let d: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let mut p: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    code.encode(&d, &mut p);
    data.iter().cloned().chain(parity).collect()
}

/// Encode equality: every shard the classic primary stored (raw chunk r on shard `chunk_mapping[r]`).
fn assert_encode(p: &Pool, f: &EcFacts, code: &Code) -> Vec<Vec<u8>> {
    let raw = encode(code, &p.data(f.k as usize, f.chunk_size as usize));
    for (r, b) in raw.iter().enumerate() {
        let s = f.chunk_mapping[r] as usize;
        assert!(
            p.matches(s, b),
            "{}: shard {s} (raw {r}) differs from classic",
            p.name
        );
    }
    raw
}

/// Every loss of up to m raw chunks the code can plan: the decode rebuilds the classic bytes.
fn assert_decodes(p: &Pool, code: &Code, raw: &[Vec<u8>]) -> usize {
    let n = raw.len();
    let mut checked = 0;
    for mask in 1u32..(1 << n) {
        if mask.count_ones() as usize > code.m() {
            continue;
        }
        let lost: Vec<usize> = (0..n).filter(|r| mask >> r & 1 == 1).collect();
        let avail: Vec<usize> = (0..n).filter(|r| mask >> r & 1 == 0).collect();
        let Some(set) = code.read_set(&lost, &avail) else {
            continue;
        };
        let have: Vec<(usize, &[u8])> = set.iter().map(|&r| (r, &raw[r][..])).collect();
        let mut out = vec![vec![0u8; raw[0].len()]; lost.len()];
        let mut o: Vec<&mut [u8]> = out.iter_mut().map(|v| &mut v[..]).collect();
        code.decode_into(&have, &lost, &mut o).unwrap();
        for (r, v) in lost.iter().zip(&out) {
            assert!(v == &raw[*r], "{}: decode of raw {r} lost {lost:?}", p.name);
        }
        checked += 1;
    }
    assert!(checked > 0, "{}: no decodable loss", p.name);
    checked
}

fn served(name: &'static str) -> (Pool, EcFacts) {
    let p = pool(name);
    assert!(
        !p.sha.is_empty(),
        "{name}: oracle has no shards (classic pool creation failed?)"
    );
    let f = p.facts();
    (p, f)
}

/// Step 1: profile syntax the mon stores raw, legacy plugin aliases, shec k = 1, a chunk that is not a multiple of 32
/// (spec ec-parity.md 1, 2, 5.1, 7).
#[test]
fn step1_pools_served_byte_exact() {
    for (name, k, m, chunk) in [
        ("isaplus", 2, 1, 8192), // k=+2 stripe_unit=8K
        ("jergeneric", 2, 1, 4096),
        ("shecgeneric", 2, 1, 4096),
        ("shec111", 1, 1, 4096),
        ("lib7", 2, 2, 4144), // liberation w=7 ps=4: 4144 % 32 == 16
    ] {
        let (p, f) = served(name);
        assert_eq!((f.k, f.m, f.chunk_size), (k, m, chunk), "{name}");
        assert!(f.primary_ok, "{name}");
        let code = code_of(&f);
        let raw = assert_encode(&p, &f, &code);
        assert_decodes(&p, &code, &raw);
    }
}

/// Step 1: isa cauchy beyond k = 32 (spec ec-parity.md 4): ceph-erasure-code-tool encode at stripe_unit 4096.
#[test]
fn step1_isa_cauchy_wide() {
    for (k, m) in [(34usize, 2usize), (40, 4)] {
        let base = dir().join("isa-wide").join(format!("k{k}m{m}"));
        let meta = std::fs::read_to_string(base.with_extension("meta")).unwrap();
        assert!(meta.starts_with("rc=0 "), "k{k}m{m}: {meta}");
        let want = sha_file(&base.with_extension("sha256"));
        let prof: BTreeMap<String, String> = [
            ("plugin", "isa".to_string()),
            ("technique", "cauchy".into()),
            ("k", k.to_string()),
            ("m", m.to_string()),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_string(), b))
        .collect();
        let chunk = 4096;
        let input = PoolEcInput {
            size: (k + m) as u32,
            min_size: k as u32 + 1,
            stripe_width: (k * chunk) as u32,
            profile: Some(&prof),
            ..Default::default()
        };
        let f = match evaluate(&input) {
            Verdict::Supported(f) => f,
            Verdict::Unsupported(r) => panic!("isa cauchy k={k}: {r}"),
        };
        let p = Pool {
            name: "isa-wide",
            profile: prof.clone(),
            object: pattern(k * 8192, k as u32),
            stripe_width: (k * chunk) as u32,
            size: (k + m) as u32,
            shards: BTreeMap::new(),
            sha: want,
        };
        let code = code_of(&f);
        let raw = assert_encode(&p, &f, &code);
        // decode: a sample of the losses (all up to m would be C(44,4) patterns)
        for lost in [
            vec![0],
            vec![k - 1, k],
            (0..m).collect(),
            (k..k + m).collect(),
        ] {
            let avail: Vec<usize> = (0..k + m).filter(|r| !lost.contains(r)).collect();
            let set = code.read_set(&lost, &avail).unwrap();
            let have: Vec<(usize, &[u8])> = set.iter().map(|&r| (r, &raw[r][..])).collect();
            let mut out = vec![vec![0u8; raw[0].len()]; lost.len()];
            let mut o: Vec<&mut [u8]> = out.iter_mut().map(|v| &mut v[..]).collect();
            code.decode_into(&have, &lost, &mut o).unwrap();
            for (r, v) in lost.iter().zip(&out) {
                assert!(v == &raw[*r], "k{k}m{m}: decode raw {r}");
            }
        }
    }
}

/// Step 1: gate verdicts for profiles the mon / tool accept without a pool in the oracle (tool-profiles.tsv,
/// mon-probes.tsv).
#[test]
fn step1_gate_verdicts() {
    let pm = |kv: &[(&str, &str)]| -> BTreeMap<String, String> {
        kv.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    };
    let verdict = |p: &BTreeMap<String, String>, size, min, sw| {
        evaluate(&PoolEcInput {
            size,
            min_size: min,
            stripe_width: sw,
            profile: Some(p),
            ..Default::default()
        })
    };
    let ok = |v: Verdict| matches!(v, Verdict::Supported(_));
    for alias in [
        "jerasure_generic",
        "jerasure_neon",
        "jerasure_sse3",
        "jerasure_sse4",
    ] {
        assert!(ok(verdict(
            &pm(&[("plugin", alias), ("k", "2"), ("m", "1")]),
            3,
            2,
            8192
        )));
    }
    for alias in ["shec_generic", "shec_neon", "shec_sse3", "shec_sse4"] {
        let p = pm(&[("plugin", alias), ("k", "2"), ("m", "1"), ("c", "1")]);
        assert!(ok(verdict(&p, 3, 2, 8192)));
    }
    // ints: strtoll grammar (leading blanks, sign, leading zeros); stripe_unit is never the OSD's business
    for k in ["+2", "02", " 2", "\t+002"] {
        let p = pm(&[
            ("plugin", "isa"),
            ("k", k),
            ("m", "1"),
            ("stripe_unit", "64Ki"),
        ]);
        assert!(ok(verdict(&p, 3, 2, 8192)), "{k:?}");
    }
    // isa: k > 32 only for cauchy (tool: cauchy k=40 m=4 valid, reed_sol_van k=40 invalid, m=33 invalid)
    let isa =
        |t: &str, k: &str, m: &str| pm(&[("plugin", "isa"), ("technique", t), ("k", k), ("m", m)]);
    assert!(ok(verdict(&isa("cauchy", "40", "4"), 44, 41, 40 * 224)));
    assert!(!ok(verdict(
        &isa("reed_sol_van", "40", "4"),
        44,
        41,
        40 * 224
    )));
    assert!(!ok(verdict(&isa("cauchy", "40", "33"), 73, 41, 40 * 224)));
    // clay over isa cauchy with k+nu > 32 (tool: chunk 8388608 at width 8192), reed_sol_van refused
    let clay = |t: &str| {
        pm(&[
            ("plugin", "clay"),
            ("k", "33"),
            ("m", "2"),
            ("d", "34"),
            ("scalar_mds", "isa"),
            ("technique", t),
        ])
    };
    assert!(ok(verdict(&clay("cauchy"), 35, 34, 33 * 8388608)));
    assert!(!ok(verdict(&clay("reed_sol_van"), 35, 34, 33 * 8388608)));
    // shec (1,1,1) (tool chunk 8192 at width 8192)
    let p = pm(&[("plugin", "shec"), ("k", "1"), ("m", "1"), ("c", "1")]);
    assert!(ok(verdict(&p, 2, 1, 8192)));
    // literal min_size: `osd pool stretch set minsz ... 3 1` gives min_size 1 on a k=2 m=1 pool
    let p = pm(&[("plugin", "isa"), ("k", "2"), ("m", "1")]);
    for min in [0, 1, 2, 3, 4] {
        assert!(ok(verdict(&p, 3, min, 8192)), "min_size {min}");
    }
    // tool chunk sizes at width 8192 that are not multiples of 32
    let jer = |kv: &[(&str, &str)]| {
        let mut v = vec![("plugin", "jerasure")];
        v.extend_from_slice(kv);
        pm(&v)
    };
    let p = jer(&[
        ("technique", "blaum_roth"),
        ("k", "4"),
        ("m", "2"),
        ("w", "6"),
        ("packetsize", "4"),
    ]);
    assert!(ok(verdict(&p, 6, 5, 4 * 2112)));
    let p = jer(&[
        ("technique", "cauchy_good"),
        ("k", "3"),
        ("m", "2"),
        ("packetsize", "4"),
        ("jerasure-per-chunk-alignment", "true"),
    ]);
    assert!(ok(verdict(&p, 5, 4, 3 * 2752)));
}

/// Step 2: accepted-path bugs. A mon-created explicit-layer lrc profile is stored with k=m=l=-1 (spec ec-parity.md
/// 14.1); shec ignores `mapping` (identity placement, spec 5.2: oracle shard0/1 = data 0/1).
#[test]
fn step2_lrc_explicit_and_shec_mapping() {
    let (p, f) = served("lrcexpl");
    assert_eq!(p.profile["k"], "-1");
    assert_eq!((f.k, f.m, f.chunk_size), (4, 4, 4096));
    assert_eq!(f.chunk_mapping, vec![2, 3, 6, 7, 0, 1, 4, 5]);
    let code = code_of(&f);
    let raw = assert_encode(&p, &f, &code);
    assert_decodes(&p, &code, &raw);

    let (p, f) = served("shecmap_DD");
    assert_eq!(p.profile["mapping"], "_DD");
    assert_eq!(f.chunk_mapping, vec![0, 1, 2]);
    let code = code_of(&f);
    let raw = assert_encode(&p, &f, &code);
    assert_decodes(&p, &code, &raw);
}

/// Step 3: identity completion (ec-parity.md 3.2).
#[test]
fn step3_mapping_completes_to_identity() {
    let (p, f) = served("isamapD");
    assert_eq!(f.chunk_mapping, vec![0, 1, 2]);
    let code = code_of(&f);
    let raw = assert_encode(&p, &f, &code);
    assert_decodes(&p, &code, &raw);
}

/// Classic pools whose encoding destroys client chunks are unsupported in both legacy modes.
#[test]
fn step3_data_rewriting_profiles_are_declined() {
    for name in ["isamap_DD", "claymap_DD_", "lrccOnD"] {
        let p = pool(name);
        for overwrites in [false, true] {
            let mut i = p.input(p.size);
            i.flag_overwrites = overwrites;
            let v = evaluate(&i);
            assert!(
                matches!(&v, Verdict::Unsupported(r) if r.contains("rewrites client data")),
                "{name}: {v:?}"
            );
        }
    }
}

/// Step 4: shec at w = 16 / 32 (spec ec-parity.md 6). Classic's encode is the byte-exact target; its w != 8 decode
/// feasibility is undefined (GF(2^8) tables on wider values), so the decoder here is our own rank-based one over
/// GF(2^w): every loss the planner accepts must rebuild the classic bytes, the rest must be refused.
#[test]
fn step4_shec_wide() {
    for (name, k, m, chunk, unit) in [
        ("shecw16", 4u32, 3u32, 4096u32, 64usize),
        ("shecw32", 4, 2, 4096, 128),
    ] {
        let (p, f) = served(name);
        assert_eq!((f.k, f.m, f.chunk_size), (k, m, chunk), "{name}");
        assert!(f.primary_ok, "{name}");
        let code = code_of(&f);
        assert_eq!(code.unit(), unit, "{name}");
        let raw = assert_encode(&p, &f, &code);
        assert_decodes(&p, &code, &raw);
    }
}

/// Degraded read from the oracle's classic shards: rebuild the lost raw chunks from the stored shard bytes alone and
/// require them byte-exact against those shards and, for a data chunk, against the oracle input object.
fn assert_oracle_decodes(p: &Pool, f: &EcFacts, code: &Code, lost: &[usize]) {
    let n = code.n();
    let bytes: Vec<&[u8]> = (0..n)
        .map(|r| &p.shards[&(f.chunk_mapping[r] as usize)][..])
        .collect();
    let avail: Vec<usize> = (0..n).filter(|r| !lost.contains(r)).collect();
    let set = code
        .read_set(lost, &avail)
        .unwrap_or_else(|| panic!("{}: no read plan for {lost:?}", p.name));
    let have: Vec<(usize, &[u8])> = set.iter().map(|&r| (r, bytes[r])).collect();
    let mut out = vec![vec![0u8; bytes[0].len()]; lost.len()];
    let mut o: Vec<&mut [u8]> = out.iter_mut().map(|v| &mut v[..]).collect();
    code.decode_into(&have, lost, &mut o)
        .unwrap_or_else(|e| panic!("{}: decode {lost:?} from {set:?}: {e:?}", p.name));
    let data = p.data(f.k as usize, f.chunk_size as usize);
    for (i, r) in lost.iter().enumerate() {
        assert!(
            out[i] == bytes[*r],
            "{}: rebuilt raw chunk {r} differs from the classic shard (lost {lost:?})",
            p.name
        );
        if *r < f.k as usize {
            assert!(
                out[i] == data[*r],
                "{}: rebuilt data chunk {r} differs from the oracle input object (lost {lost:?})",
                p.name
            );
        }
    }
}

/// Step 6 (spec ec-parity.md 10): clay over the jerasure bit-matrix scalars is a primary. The sub-code regions are
/// packets of 8 symbols, so encode must still reproduce the classic shard bytes (oracle sha256, shards > 16 KiB) and
/// every loss up to m must rebuild them.
#[test]
fn step6_clay_bitmatrix_primary() {
    for (name, k, m, d, tech, sub) in [
        ("claycg425", 4u32, 2u32, 5u32, "cauchy_good", 8u32),
        ("clayco425", 4, 2, 5, "cauchy_orig", 8),
        ("clayl8425", 4, 2, 5, "liber8tion", 8),
        ("claycg324", 3, 2, 4, "cauchy_good", 8),
    ] {
        let (p, f) = served(name);
        assert_eq!(
            (f.k, f.m, f.chunk_size, f.sub_chunks, f.primary_ok),
            (k, m, 524288, sub, true),
            "{name}"
        );
        let num = |key: &str| p.profile[key].parse::<u32>().unwrap();
        assert_eq!(
            (
                num("k"),
                num("m"),
                num("d"),
                p.profile["technique"].as_str()
            ),
            (k, m, d, tech),
            "{name}"
        );
        let code = code_of(&f);
        let raw = assert_encode(&p, &f, &code);
        assert_decodes(&p, &code, &raw);
    }
}

/// Step 5 (spec ec-parity.md 9): clay over a scalar shec with m >= 3 is a primary, not shard-only. The encode is the
/// folded shec encode (ec-clay.md 4) and must reproduce the shard bytes a classic primary stored; the decode solves
/// each lane (9.2), so the degraded reads classic recorded rebuild the lost shards exactly and the patterns with no
/// decodable lane are refused (never classic garbage).
#[test]
fn step5_clay_shec_primary() {
    for (name, chunk, sub) in [("clayshec435", 4096u32, 16u32), ("clayshec436", 4320, 27)] {
        let (p, f) = served(name);
        assert_eq!(
            (f.k, f.m, f.chunk_size, f.sub_chunks),
            (4, 3, chunk, sub),
            "{name}"
        );
        assert!(f.primary_ok, "{name}");
        let code = code_of(&f);
        let raw = assert_encode(&p, &f, &code);
        assert_decodes(&p, &code, &raw);
        // destructive.tsv: degraded reads of these lost shard sets returned the object
        for lost in [
            vec![0usize],
            vec![1],
            vec![0, 1],
            vec![0, 4],
            vec![1, 5],
            vec![2, 3],
        ] {
            assert_oracle_decodes(&p, &f, &code, &lost);
        }
        // every single loss reads back (spec 9.2), for both pools and on every shard, not only the probed 0 and 1
        for r in 0..7usize {
            assert_oracle_decodes(&p, &f, &code, &[r]);
        }
    }
    // clayshec435 losing raw shards 0 and 4 fails in classic (destructive.tsv: rc=1, its per-plane decoder finds no
    // plan) but the lane system has a solution: croit-flashstore-osd serves the correct bytes (spec 9.2, any correct
    // method). Losing 0, 4 and 6 leaves no decodable lane; that must be refused, not guessed.
    let (p, f) = served("clayshec435");
    let code = code_of(&f);
    assert_oracle_decodes(&p, &f, &code, &[0, 4]);
    let avail: Vec<usize> = (0..7).filter(|r| ![0, 4, 6].contains(r)).collect();
    assert_eq!(
        code.read_set(&[0, 4, 6], &avail),
        None,
        "clayshec435: no decodable lane for 0,4,6"
    );
}

/// Clay pools of the oracle (`testdata/ec-parity/pools/`).
const CLAY_POOLS: [&str; 6] = [
    "claycg324",
    "claycg425",
    "clayco425",
    "clayl8425",
    "clayshec435",
    "clayshec436",
];

/// The committed table `crates/ec/tests/data/clay_decode_beyond_classic.tsv`: patterns whose recorded classic outcome
/// is a refusal (`destructive.tsv`, rc != 0) while the croit decoder serves them.
fn beyond_classic() -> Vec<(&'static str, Vec<usize>)> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/clay_decode_beyond_classic.tsv");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("pool\t"))
        .map(|l| {
            let w: Vec<&str> = l.split('\t').collect();
            assert_eq!(w.len(), 4, "table row: {l}");
            assert_eq!(w[2], "decode ok", "table row: {l}");
            assert!(w[3].starts_with("rc=1"), "table row: {l}");
            let name = *CLAY_POOLS
                .iter()
                .find(|n| **n == w[0])
                .unwrap_or_else(|| panic!("table row: unknown pool {l}"));
            let lost: Vec<usize> = w[1].split(',').map(|x| x.parse().unwrap()).collect();
            (name, lost)
        })
        .collect()
}

/// Lead review: `clayshec435` losing raw shards 0 and 4 fails in classic (`destructive.tsv`: rc=1, its per-plane
/// decoder finds no plan) while the lane system has a solution (spec ec-parity.md 9.2). Serving such a pattern is only
/// acceptable with the bytes proven, so every row of `tests/data/clay_decode_beyond_classic.tsv` is rebuilt here from
/// the oracle's stored shards alone and compared byte-exact with the oracle-encoded shards and with the oracle input
/// object (`gen.sh`: `pattern(stripe_width * 2 + 7, seed)`); the encode of that input must reproduce the oracle shards
/// in turn. The table is closed by a sweep (a classic refusal the decoder can plan and that has no proven row fails
/// here) and every pattern up to m losses of the clay pools whose shards are stored raw must rebuild those bytes too:
/// clay never serves unproven bytes, and a pool whose shards are not stored raw (shards > 16 KiB) cannot be proven and
/// must be refused like classic instead.
#[test]
fn step5_clay_serves_beyond_classic() {
    let table = beyond_classic();
    assert!(!table.is_empty(), "empty clay_decode_beyond_classic.tsv");
    let dest = std::fs::read_to_string(dir().join("destructive.tsv")).unwrap();
    for (name, lost) in &table {
        let (p, f) = served(name);
        let code = code_of(&f);
        // the classic refusal this row claims
        let key = format!(
            "degraded-read {name} lost shard(s) {}",
            lost.iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
        let classic = dest
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .find(|(probe, _)| *probe == key)
            .unwrap_or_else(|| panic!("{name}: no recorded classic probe for {lost:?}"))
            .1;
        assert!(
            classic.starts_with("rc=1"),
            "{name}: classic did not refuse {lost:?}: {classic}"
        );
        // the oracle shards the proof rests on: stored raw and matching their recorded sha256
        assert_eq!(f.chunk_mapping.len(), code.n(), "{name}");
        for (r, &s) in f.chunk_mapping.iter().enumerate() {
            let s = s as usize;
            let b = p.shards.get(&s).unwrap_or_else(|| {
                panic!(
                    "{name}: oracle shard {s} (raw {r}) is not stored, its bytes cannot be proven"
                )
            });
            let want = p
                .sha
                .get(&s)
                .unwrap_or_else(|| panic!("{name}: no sha256 for oracle shard {s}"));
            assert_eq!(
                sha(b).as_str(),
                want.as_str(),
                "{name}: oracle shard {s} is not its sha256"
            );
        }
        // decode from those shards alone: shard bytes and input object byte-exact
        assert_oracle_decodes(&p, &f, &code, lost);
        // and the encode of the oracle input reproduces every oracle shard
        let data = p.data(f.k as usize, f.chunk_size as usize);
        for (r, b) in encode(&code, &data).iter().enumerate() {
            let s = f.chunk_mapping[r] as usize;
            assert!(
                p.matches(s, b),
                "{name}: encode raw {r} differs from oracle shard {s}"
            );
        }
    }
    // the table is complete: every recorded classic refusal the decoder can plan must be proven in it
    for name in CLAY_POOLS {
        let (_, f) = served(name);
        let code = code_of(&f);
        let prefix = format!("degraded-read {name} ");
        for (probe, res) in dest.lines().filter_map(|l| l.split_once('\t')) {
            if !probe.starts_with(&prefix) || !res.starts_with("rc=1") {
                continue;
            }
            let lost: Vec<usize> = probe
                .split("lost shard(s) ")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .map(|x| x.parse().unwrap())
                .collect();
            let avail: Vec<usize> = (0..code.n()).filter(|r| !lost.contains(r)).collect();
            assert!(
                code.read_set(&lost, &avail).is_none()
                    || table.iter().any(|(n, l)| *n == name && *l == lost),
                "{name}: {lost:?} is served beyond classic but not proven in \
                 clay_decode_beyond_classic.tsv"
            );
        }
    }
    // and no unprobed pattern may serve wrong bytes: every pattern up to m losses of a clay pool whose shards are
    // stored raw, whenever the codec plans it, must rebuild the oracle shards and the oracle input
    for name in CLAY_POOLS {
        let (p, f) = served(name);
        let code = code_of(&f);
        let n = code.n();
        if (0..n).any(|r| !p.shards.contains_key(&(f.chunk_mapping[r] as usize))) {
            continue; // shards > 16 KiB are not stored raw: no oracle bytes to prove against
        }
        let mut planned = 0usize;
        for mask in 1u32..(1 << n) {
            if mask.count_ones() as usize > code.m() {
                continue;
            }
            let lost: Vec<usize> = (0..n).filter(|r| mask >> r & 1 == 1).collect();
            let avail: Vec<usize> = (0..n).filter(|r| mask >> r & 1 == 0).collect();
            if code.read_set(&lost, &avail).is_none() {
                continue;
            }
            assert_oracle_decodes(&p, &f, &code, &lost);
            planned += 1;
        }
        assert!(planned > 0, "{name}: no decodable pattern");
    }
}

/// Clay pools that store only the sha256 of their shards (shards > 16 KiB).
const CLAY_SHA_ONLY_POOLS: [&str; 4] = ["claycg324", "claycg425", "clayco425", "clayl8425"];

/// The committed table `crates/ec/tests/data/clay_decode_proven_unprobed.tsv`: every erasure pattern of size 1..=m of
/// the sha-only clay pools with the decoder's outcome (`decode proven` / `refused`). These patterns are not probes of
/// `destructive.tsv`, so no classic outcome exists for them and they are not rows of
/// `clay_decode_beyond_classic.tsv`.
fn proven_unprobed() -> Vec<(&'static str, Vec<usize>, String)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/clay_decode_proven_unprobed.tsv");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("pool\t"))
        .map(|l| {
            let w: Vec<&str> = l.split('\t').collect();
            assert_eq!(w.len(), 3, "table row: {l}");
            assert!(
                w[2] == "decode proven" || w[2] == "refused",
                "table row: {l}"
            );
            let name = *CLAY_SHA_ONLY_POOLS
                .iter()
                .find(|n| **n == w[0])
                .unwrap_or_else(|| panic!("table row: unknown pool {l}"));
            let lost: Vec<usize> = w[1].split(',').map(|x| x.parse().unwrap()).collect();
            (name, lost, w[2].to_string())
        })
        .collect()
}

/// Lead review follow-up: the sha-only clay pools store no shard bytes, only their sha256. The encode of the oracle
/// input regenerated from `pools/<pool>/meta` (gen.sh `pattern`) must reproduce every stored sha256; then our encoded
/// shards are the oracle's bytes and decoding them proves the decode against oracle bytes. Every erasure pattern of
/// size 1..=m is decoded from the remaining encoded shards and the rebuilt chunks are compared byte-exact with the
/// oracle input (data chunks) and with the encoded shards (all chunks). A pattern the codec refuses must be a typed
/// refusal (no read plan, or a decode error), never a panic; it is recorded as `refused`. A sha mismatch fails here
/// (with the pool name) before any pattern is proven, and in that case the pool must not be served.
#[test]
fn step5_clay_sha_only_pools_proven() {
    let mut rows: Vec<(&'static str, Vec<usize>, String)> = Vec::new();
    for name in CLAY_SHA_ONLY_POOLS {
        let (p, f) = served(name);
        let code = code_of(&f);
        // 1. the encode of the oracle input is the oracle's bytes: every stored shard sha256 matches
        let raw = assert_encode(&p, &f, &code);
        let data = p.data(f.k as usize, f.chunk_size as usize);
        // 2. every erasure pattern of size 1..=m, decoded from the remaining encoded shards
        let n = code.n();
        for mask in 1u32..(1 << n) {
            if mask.count_ones() as usize > code.m() {
                continue;
            }
            let lost: Vec<usize> = (0..n).filter(|r| mask >> r & 1 == 1).collect();
            let avail: Vec<usize> = (0..n).filter(|r| mask >> r & 1 == 0).collect();
            let outcome = match code.read_set(&lost, &avail) {
                None => "refused".to_string(),
                Some(set) => {
                    let known: Vec<(usize, &[u8])> =
                        set.iter().map(|&r| (r, &raw[r][..])).collect();
                    let mut out = vec![vec![0u8; raw[0].len()]; lost.len()];
                    let mut o: Vec<&mut [u8]> = out.iter_mut().map(|v| &mut v[..]).collect();
                    match code.decode_into(&known, &lost, &mut o) {
                        Err(_) => "refused".to_string(),
                        Ok(()) => {
                            for (i, r) in lost.iter().enumerate() {
                                assert!(
                                    out[i] == raw[*r],
                                    "{name}: rebuilt raw {r} differs from the oracle shard (lost {lost:?})"
                                );
                                if *r < f.k as usize {
                                    assert!(
                                        out[i] == data[*r],
                                        "{name}: rebuilt data chunk {r} differs from the oracle input (lost {lost:?})"
                                    );
                                }
                            }
                            "decode proven".to_string()
                        }
                    }
                }
            };
            rows.push((name, lost, outcome));
        }
    }
    assert_eq!(
        rows,
        proven_unprobed(),
        "crates/ec/tests/data/clay_decode_proven_unprobed.tsv"
    );
}

/// Helper read buffer of raw chunk `shard` for repairing `lost` (spec ec-clay.md 6.3): the repair sub-chunk ranges of
/// every stripe of the chunk, ascending.
fn repair_helper(cc: &ClayCodec, chunk: usize, shard: &[u8], lost: usize) -> Vec<u8> {
    let sc = chunk / cc.sub_chunk_count();
    let ranges = cc.repair_subchunks(lost);
    let mut v = Vec::new();
    for st in (0..shard.len()).step_by(chunk) {
        for (f, c) in &ranges {
            v.extend_from_slice(&shard[st + f * sc..st + (f + c) * sc]);
        }
    }
    v
}

/// Lead review item b: repair one lost chunk from helper shards that are oracle-encoded bytes, and compare the repaired
/// chunk byte-exact with the oracle's shard. `clayshec435` stores its shards raw, so the helpers are those files; the
/// sha-only pools (claycg425, clayco425) store only sha256, so the helpers are our encode of the regenerated oracle
/// input, which `assert_encode` proves equal to every stored sha256 (and thus to the oracle bytes). The helper set is
/// the one the repair plan requests (`minimum_to_repair`, spec 6.2); its sub-chunks come from `repair_subchunks`
/// (spec 6.1). `clayshec435` runs a shingled shec sub-code, which is not MDS, so it has no 6.4 repair plan: there the
/// whole-chunk recovery path is checked instead, and the split is asserted per pool (planned vs fallback).
#[test]
fn step5_clay_repair_against_oracle() {
    for (name, files, plan) in [
        ("clayshec435", true, false),
        ("claycg425", false, true),
        ("clayco425", false, true),
    ] {
        let (p, f) = served(name);
        let code = code_of(&f);
        let raw = assert_encode(&p, &f, &code);
        let n = code.n();
        let chunk = f.chunk_size as usize;
        // oracle-encoded bytes of every raw chunk: the stored shard files, or the sha-verified encode
        let shards: Vec<Vec<u8>> = if files {
            (0..n)
                .map(|r| p.shards[&(f.chunk_mapping[r] as usize)].clone())
                .collect()
        } else {
            raw
        };
        let cp = EcProfile::parse(&f.profile)
            .unwrap_or_else(|e| panic!("{name}: profile: {e}"))
            .clay
            .unwrap_or_else(|| panic!("{name}: not a clay profile"));
        let mut cc = ClayCodec::new(&cp).unwrap_or_else(|| panic!("{name}: no clay codec"));
        cc.set_chunk(chunk);
        let (mut repaired, mut recovered) = (0usize, 0usize);
        for lost in 0..n {
            let avail: Vec<usize> = (0..n).filter(|r| *r != lost).collect();
            match cc.minimum_to_repair(lost, &avail) {
                Some(helpers) => {
                    let bufs: Vec<Vec<u8>> = helpers
                        .iter()
                        .map(|&r| repair_helper(&cc, chunk, &shards[r], lost))
                        .collect();
                    let hv: Vec<(usize, &[u8])> = helpers
                        .iter()
                        .copied()
                        .zip(bufs.iter().map(|b| &b[..]))
                        .collect();
                    let mut out = vec![0u8; shards[lost].len()];
                    cc.repair(lost, &hv, &mut out)
                        .unwrap_or_else(|e| panic!("{name}: repair chunk {lost}: {e:?}"));
                    assert!(
                        out == shards[lost],
                        "{name}: repaired chunk {lost} (helpers {helpers:?}) differs from the oracle shard"
                    );
                    repaired += 1;
                }
                None => {
                    // no 6.4 repair plan: whole-chunk recovery from the surviving shards
                    let set = code
                        .read_set(&[lost], &avail)
                        .unwrap_or_else(|| panic!("{name}: no read plan for chunk {lost}"));
                    let have: Vec<(usize, &[u8])> =
                        set.iter().map(|&r| (r, &shards[r][..])).collect();
                    let mut out = vec![0u8; shards[lost].len()];
                    {
                        let mut o: Vec<&mut [u8]> = vec![&mut out[..]];
                        code.decode_into(&have, &[lost], &mut o)
                            .unwrap_or_else(|e| panic!("{name}: decode chunk {lost}: {e:?}"));
                    }
                    assert!(
                        out == shards[lost],
                        "{name}: recovered chunk {lost} differs from the oracle shard"
                    );
                    recovered += 1;
                }
            }
        }
        let want = if plan { (n, 0) } else { (0, n) };
        assert_eq!(
            (repaired, recovered),
            want,
            "{name}: {repaired} repair plans, {recovered} whole-chunk recoveries"
        );
    }
}
