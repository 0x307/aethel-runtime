//! Fixed fixtures and input helpers shared by the fuzz targets and the seed
//! generator. Everything here is deterministic: constant seeds, no OS RNG.

use std::sync::OnceLock;

use aethel_auth::{
    Approval, Bounds, Delegation, DelegationRevocation, Holder, LoginProof,
};
use aethel_core::signing::Identity;

// ---- aethel-auth ---------------------------------------------------------------

/// The relying party every fixed statement is made for.
pub const AUDIENCE: &[u8] = b"https://pay.example.com";
pub const NOW: u64 = 1_800_000_100;
pub const NOT_BEFORE: u64 = 1_800_000_000;
pub const EXPIRES: u64 = 1_800_003_600;
/// The one action the fuzzed requests ask for.
pub const ACTION: &[u8] = b"pay";
/// The amount of the fixed approval.
pub const AMOUNT: u128 = 50;

/// A party: an ML-DSA-65 identity and its P-256 key, so its key is hybrid.
pub struct Party {
    pub id: Identity,
    pub es: p256::SecretKey,
}

impl Party {
    fn new(seed: u8) -> Self {
        let id = Identity::generate(&[seed; 32]).expect("32 bytes of entropy");
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_add(0x80);
        }
        let es = p256::SecretKey::from_slice(&d).expect("a scalar in range");
        Party { id, es }
    }

    pub fn key(&self) -> Vec<u8> {
        self.id.composite_public_key(&self.es).as_bytes().to_vec()
    }

    pub fn holder(&self) -> Holder<'_> {
        Holder::new_hybrid(&self.id, &self.es, AUDIENCE)
    }
}

pub struct Cast {
    pub owner: Party,
    pub agent: Party,
    pub owner_key: Vec<u8>,
    pub agent_key: Vec<u8>,
}

pub fn cast() -> &'static Cast {
    static C: OnceLock<Cast> = OnceLock::new();
    C.get_or_init(|| {
        let owner = Party::new(0x11);
        let agent = Party::new(0x22);
        let (owner_key, agent_key) = (owner.key(), agent.key());
        Cast {
            owner,
            agent,
            owner_key,
            agent_key,
        }
    })
}

pub fn bounds() -> Bounds {
    Bounds {
        actions: vec![b"pay".to_vec(), b"refund".to_vec(), b"read".to_vec()],
        max_per_invocation: Some(10_000),
        max_total: Some(20_000),
        window_secs: Some(86_400),
        approval_required_above: Some(100),
        approvers: Vec::new(),
    }
}

/// The fixed native delegation: owner to agent, the same bounds.
pub fn delegation() -> &'static Delegation {
    static D: OnceLock<Delegation> = OnceLock::new();
    D.get_or_init(|| {
        let c = cast();
        c.owner
            .holder()
            .delegate_to(c.agent_key.clone(), bounds(), NOT_BEFORE, EXPIRES)
    })
}

pub fn delegation_bytes() -> &'static [u8] {
    static B: OnceLock<Vec<u8>> = OnceLock::new();
    B.get_or_init(|| delegation().to_bytes())
}

pub fn login_bytes() -> Vec<u8> {
    let p: LoginProof = cast().agent.holder().login([3u8; 32], NOW - 1, 60);
    p.to_bytes()
}

pub fn approval_bytes() -> Vec<u8> {
    let a: Approval = cast().owner.holder().approve(
        delegation(),
        &[9u8; 32],
        ACTION,
        AMOUNT,
        [4u8; 32],
        NOW - 1,
        120,
    );
    a.to_bytes()
}

pub fn revocation_bytes() -> Vec<u8> {
    let r: DelegationRevocation = cast().owner.holder().revoke_delegation(delegation(), NOW - 1);
    r.to_bytes()
}

// ---- input helpers -------------------------------------------------------------

/// Read one chunk: a little-endian `u16` length, then that many bytes (clamped
/// to what is left). Advances `data` past the chunk.
pub fn take_chunk<'a>(data: &mut &'a [u8]) -> &'a [u8] {
    if data.len() < 2 {
        let all = *data;
        *data = &[];
        return all;
    }
    let want = u16::from_le_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    let n = want.min(rest.len());
    let (chunk, tail) = rest.split_at(n);
    *data = tail;
    chunk
}

/// Write one chunk in the format [`take_chunk`] reads.
pub fn put_chunk(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Apply byte edits to a copy of `base`. Each edit is three bytes: a
/// little-endian `u16` position (taken modulo the length) and an XOR mask.
pub fn apply_edits(base: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    if out.is_empty() {
        return out;
    }
    for e in edits.chunks_exact(3) {
        let pos = u16::from_le_bytes([e[0], e[1]]) as usize % out.len();
        out[pos] ^= e[2];
    }
    out
}

/// Minimal executor for the crate's async API: the in-memory nonce store never
/// parks.
pub fn block_on<F: core::future::Future>(f: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut f = Box::pin(f);
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future parked"),
    }
}
