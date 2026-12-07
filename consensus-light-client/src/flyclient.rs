//! FlyClient history primitives for the anchored, whole-second ASERT rules.
//! An interval witness establishes that a target schedule is possible. Chain
//! selection also needs authenticated history, proof of work and sampling.

use crate::{
    add_work, asert_next_bits, bitcoin80_validate_compact, block_work_from_target, mul_work_u64,
    AsertAnchor, LightClientError, Work48, ASERT_HALF_LIFE_MS, ASERT_TARGET_SPACING_MS,
};
use alloc::{collections::BTreeMap, vec::Vec};

pub mod history;
pub mod proof;
pub mod sampling;

const SPACING_SECONDS: u64 = ASERT_TARGET_SPACING_MS / 1000;
const _: () = assert!(ASERT_TARGET_SPACING_MS % 1000 == 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boundary {
    pub height: u64,
    pub second: u32,
}

/// Covers the children strictly after `before`, through `after` inclusive.
/// The final child's own time is not an input to its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    pub before: Boundary,
    pub after: Boundary,
    pub first_second: u32,
    pub first_bits: u32,
    pub last_bits: u32,
    pub work: Work48,
}

/// Targets repeat when parent time and height advance by exactly one spacing
/// per block. A run is a witness to one possible schedule inside an interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeRun {
    pub first_second: u32,
    pub blocks: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntervalError {
    Boundary,
    Target,
    Work,
    Arithmetic,
    Native(LightClientError),
}

impl From<LightClientError> for IntervalError {
    fn from(error: LightClientError) -> Self {
        Self::Native(error)
    }
}

fn target_at(anchor: AsertAnchor, parent: Boundary) -> Result<u32, IntervalError> {
    Ok(asert_next_bits(
        anchor,
        parent.height,
        u64::from(parent.second) * 1000,
        ASERT_TARGET_SPACING_MS,
        ASERT_HALF_LIFE_MS,
    )?)
}

/// Check a compressed witness without expanding it. Returns only after
/// reconstructing a legal timestamp schedule with precisely the claimed work.
/// The caller authenticates the interval and obtains the anchor from genesis.
pub fn verify_interval(
    anchor: AsertAnchor,
    interval: &Interval,
    runs: &[TimeRun],
) -> Result<(), IntervalError> {
    let mut height = interval.before.height;
    if runs.first().map(|run| run.first_second) != Some(interval.before.second)
        || height < anchor.height
        || height >= interval.after.height
    {
        return Err(IntervalError::Boundary);
    }
    let mut previous_second = None;
    let mut last_bits = None;
    let mut work = [0; 48];
    let first_height = height + 1;
    let mut first_second = interval.after.second;
    for run in runs {
        if run.blocks == 0 || previous_second.is_some_and(|second| run.first_second <= second) {
            return Err(IntervalError::Boundary);
        }
        let next_height = height
            .checked_add(u64::from(run.blocks))
            .ok_or(IntervalError::Arithmetic)?;
        let last_second =
            u64::from(run.first_second) + (u64::from(run.blocks) - 1) * SPACING_SECONDS;
        if next_height > interval.after.height || last_second >= u64::from(interval.after.second) {
            return Err(IntervalError::Boundary);
        }
        if height <= first_height && first_height < next_height {
            first_second =
                (u64::from(run.first_second) + (first_height - height) * SPACING_SECONDS) as u32;
        }
        let bits = target_at(
            anchor,
            Boundary {
                height,
                second: run.first_second,
            },
        )?;
        if height == interval.before.height && bits != interval.first_bits {
            return Err(IntervalError::Target);
        }
        let block_work = block_work_from_target(&bitcoin80_validate_compact(bits)?);
        work = add_work(&work, &mul_work_u64(&block_work, u64::from(run.blocks))?)?;
        previous_second = Some(last_second as u32);
        last_bits = Some(bits);
        height = next_height;
    }
    if height != interval.after.height || first_second != interval.first_second {
        return Err(IntervalError::Boundary);
    }
    if last_bits != Some(interval.last_bits) {
        return Err(IntervalError::Target);
    }
    if work != interval.work {
        return Err(IntervalError::Work);
    }
    Ok(())
}

/// Regroup interior timestamps with equal ASERT deviations. The endpoints of
/// the parent-time sequence are retained, as are the multiset of targets and
/// total work. Differences are relative to the first nominal block time.
/// In a legal trace a deviation can fall by at most spacing - 1 each step.
/// Thus gaps at least one spacing apart can only be crossed upward. Visit
/// these components in ascending order, descending within each component.
pub fn interval_witness(parent_seconds: &[u32]) -> Result<Vec<TimeRun>, IntervalError> {
    let (&first, rest) = parent_seconds
        .split_first()
        .ok_or(IntervalError::Boundary)?;
    if rest.is_empty() {
        return Ok(alloc::vec![TimeRun {
            first_second: first,
            blocks: 1
        }]);
    }
    let (&second, tail) = rest.split_first().ok_or(IntervalError::Boundary)?;
    if second <= first {
        return Err(IntervalError::Boundary);
    }
    if tail.is_empty() {
        if u64::from(first) + SPACING_SECONDS == u64::from(second) {
            return Ok(alloc::vec![TimeRun {
                first_second: first,
                blocks: 2
            }]);
        }
        return Ok(alloc::vec![
            TimeRun {
                first_second: first,
                blocks: 1
            },
            TimeRun {
                first_second: second,
                blocks: 1
            }
        ]);
    }
    let (&last, interior) = tail.split_last().ok_or(IntervalError::Boundary)?;
    let mut counts = BTreeMap::<i64, u32>::new();
    let mut previous = second;
    for (i, &second) in interior.iter().enumerate() {
        if second <= previous {
            return Err(IntervalError::Boundary);
        }
        let offset = i64::try_from(i + 2).map_err(|_| IntervalError::Arithmetic)?;
        let deviation = i64::from(second) - offset * SPACING_SECONDS as i64;
        *counts.entry(deviation).or_default() += 1;
        previous = second;
    }
    if last <= previous {
        return Err(IntervalError::Boundary);
    }
    let mut runs: Vec<TimeRun> = Vec::new();
    let mut offset = 0i64;
    let mut append = |deviation: i64, blocks: u32| -> Result<(), IntervalError> {
        let start = deviation + offset * SPACING_SECONDS as i64;
        let first_second = u32::try_from(start).map_err(|_| IntervalError::Boundary)?;
        if let Some(prev) = runs.last_mut() {
            let next = u64::from(prev.first_second) + u64::from(prev.blocks) * SPACING_SECONDS;
            if next == u64::from(first_second) {
                prev.blocks = prev
                    .blocks
                    .checked_add(blocks)
                    .ok_or(IntervalError::Arithmetic)?;
                offset += i64::from(blocks);
                return Ok(());
            }
        }
        runs.push(TimeRun {
            first_second,
            blocks,
        });
        offset += i64::from(blocks);
        Ok(())
    };
    append(i64::from(first), 1)?;
    append(i64::from(second) - SPACING_SECONDS as i64, 1)?;
    let distinct: Vec<_> = counts.into_iter().collect();
    for component in
        distinct.chunk_by(|(left, _), (right, _)| right - left < SPACING_SECONDS as i64)
    {
        for &(deviation, count) in component.iter().rev() {
            append(deviation, count)?;
        }
    }
    let last_offset =
        i64::try_from(parent_seconds.len() - 1).map_err(|_| IntervalError::Arithmetic)?;
    append(i64::from(last) - last_offset * SPACING_SECONDS as i64, 1)?;
    Ok(runs)
}

#[cfg(test)]
mod tests;
