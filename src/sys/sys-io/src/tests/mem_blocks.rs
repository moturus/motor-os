//! Physical placement by the kernel's block allocator: fresh eager
//! allocations pack into few 2 MiB blocks.

use super::ok;
use crate::self_test::st_assert_eq;
use moto_sys::SysMem;
use moto_sys::sys_mem::PAGE_SIZE_SMALL;

const BLOCK_SHIFT: u64 = 21;
const PIECES: usize = 8;
const PIECE_PAGES: u64 = 256;

// Eight 1 MiB pieces: ideal packing needs four blocks. The allocator drains
// every split block that boot left partially free before splitting a whole
// one, so each split block present at the start may take a piece; how many
// there are depends on the guest size and the boot, so the count comes from
// the kernel's own metric (a split block that is already full only loosens
// the bound). Each CPU adds the block its cursor was filling plus one more
// when a piece straddles two fresh blocks.
const IDEAL_BLOCKS: usize = 4;

fn split_blocks() -> Result<u64, String> {
    use moto_sdk::stats::Collector;

    let kernel = Collector::kernel();
    let descs = ok(Collector::describe(&kernel))?;
    let desc = descs.iter().find(|desc| desc.name == "mem.blocks_split");
    let desc = desc.ok_or("no kernel metric 'mem.blocks_split'")?;
    ok(Collector::read(
        &kernel,
        desc.id,
        moto_sdk::stats::SCOPE_GLOBAL,
    ))
}

/// The budget holds only while nothing else allocates, so this test runs
/// alone, before sys-io has other threads and the system other processes.
pub(crate) fn placement() -> Result<(), String> {
    let split_at_start = split_blocks()? as usize;
    let mut frames = Vec::with_capacity(PIECES * PIECE_PAGES as usize);
    let mut pieces = [0; PIECES];
    for piece in &mut pieces {
        *piece = ok(SysMem::alloc(PAGE_SIZE_SMALL, PIECE_PAGES))?;
    }
    for piece in pieces {
        for page in 0..PIECE_PAGES {
            frames.push(ok(SysMem::virt_to_phys(piece + page * PAGE_SIZE_SMALL))?);
        }
    }
    for piece in pieces {
        ok(SysMem::free(piece))?;
    }

    frames.sort_unstable();
    frames.dedup();
    // No frame backs two live pages.
    st_assert_eq!(frames.len(), PIECES * PIECE_PAGES as usize);
    frames.dedup_by_key(|frame| *frame >> BLOCK_SHIFT);
    let (blocks, cpus) = (frames.len(), moto_sys::num_cpus() as usize);
    let budget = IDEAL_BLOCKS + split_at_start + 2 * cpus;
    log::info!(
        "sys-io self-test: 8 MiB of fresh pages in {blocks} distinct 2 MiB blocks \
         (budget {budget}: {split_at_start} split at start)"
    );
    if blocks > budget {
        return Err(format!(
            "placement spread over {blocks} blocks, budget {budget}"
        ));
    }
    Ok(())
}
