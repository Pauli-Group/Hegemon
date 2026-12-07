//! Work-coordinate challenges for qualification of genesis-only bootstrap.
//! Challenges bind the candidate tip before selecting any openings. This
//! sampler by itself confers no chain-selection authority.
use super::history::Network;
use crate::{native_rules_hash, subtract_assign, Hash32, Work48};

pub const DRAWS_PER_WINDOW: usize = 1024;
const MAX_REJECTIONS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SamplingError {
    EmptyHistory,
    RejectionLimit,
}

/// Run the check once for every draw, including repeats. Widths are
/// 1, 2, 4, ... up to total work, with the last window clipped to the prefix.
/// The coordinate is measured from genesis in the half-open range [0,total).
pub fn visit_challenges<E>(
    network: &Network,
    tip_hash: Hash32,
    height: u64,
    total: Work48,
    mut visit: impl FnMut(&Work48, &Work48) -> Result<(), E>,
) -> Result<(), E>
where
    E: From<SamplingError>,
{
    if height == 0 || total == [0; 48] {
        return Err(SamplingError::EmptyHistory.into());
    }
    let mut domain = blake3::Hasher::new();
    domain.update(b"hegemon.flyclient.challenge.work.v1\0");
    domain.update(&network.chain_id);
    domain.update(&network.genesis_hash);
    domain.update(&native_rules_hash(&network.chain_id, height));
    domain.update(&tip_hash);
    domain.update(&height.to_le_bytes());
    domain.update(&total);
    let mut one = [0; 48];
    one[47] = 1;
    for exponent in 0..=384usize {
        let mut width = total;
        if exponent < 384 {
            let mut power = [0; 48];
            power[47 - exponent / 8] = 1 << (exponent % 8);
            width = power.min(total);
        }
        let mut window = domain.clone();
        window.update(&width);
        let mut random = window.finalize_xof();
        let mut maximum = width;
        subtract_assign(&mut maximum, &one);
        let first = maximum.iter().position(|&byte| byte != 0);
        for _ in 0..DRAWS_PER_WINDOW {
            let mut offset = [0; 48];
            if let Some(index) = first {
                let mask = 0xff >> maximum[index].leading_zeros();
                let mut accepted = false;
                for _ in 0..MAX_REJECTIONS {
                    random.fill(&mut offset[index..]);
                    offset[index] &= mask;
                    if offset < width {
                        accepted = true;
                        break;
                    }
                }
                if !accepted {
                    return Err(SamplingError::RejectionLimit.into());
                }
            }
            // Offset zero selects the last work unit of the history.
            let mut coordinate = total;
            subtract_assign(&mut coordinate, &one);
            subtract_assign(&mut coordinate, &offset);
            visit(&width, &coordinate)?;
        }
        if width == total {
            break;
        }
    }
    Ok(())
}
