//! Small, explicit tree shapes exercise the same operations as large files.
use super::{KV, NonRootNode, RootNode};
use crate::layout::{
    BLOCK_SIZE, BTREE_ROOT_OFFSET, BlockHeader, BlockNo, BlockType, DirEntryBlock, Superblock,
};
use crate::tests::{
    MotorFs, create_fs, init_logger, open_fs, resize_and_reopen, resize_pat, resize_verify,
    resize_write_blocks,
};
use crate::{EntryIdInternal, ROOT_DIR_ID, Txn};
use moto_sdk::async_fs::{
    AccessPermissions, EntryId, EntryKind, FileSystem, Role, RolePermissions,
};
use std::io::Result;

const BS: u64 = BLOCK_SIZE as u64;

fn run(tag: &str, test: impl AsyncFnOnce(&str, MotorFs, u64) -> Result<()>) {
    init_logger();
    let rt = tokio::runtime::LocalRuntime::new().unwrap();
    rt.block_on(async {
        let tag = format!("motor_fs_{tag}");
        let fs = create_fs(&tag, 1024).await?;
        let full = fs.empty_blocks().await?;
        test(&tag, fs, full).await?;
        std::fs::remove_file(std::env::temp_dir().join(tag))
    })
    .unwrap();
}

async fn create_file(fs: &mut MotorFs) -> Result<EntryId> {
    fs.create_entry(
        Role::System,
        ROOT_DIR_ID,
        EntryKind::File,
        "f",
        RolePermissions::all(AccessPermissions::Rwx),
    )
    .await
}

// Observe the free list directly. A correct total while the list is nonempty
// does not establish that all of its nodes can be reused.
async fn drain(fs: &mut MotorFs, full: u64) -> Result<()> {
    let filler = create_file(fs).await?;
    let sb = fs.block_cache().get_block(0).await?;
    let mut n = 0;
    while !sb
        .block()
        .get_at_offset::<Superblock>(0)
        .freelist_is_empty()
    {
        assert!(n < full);
        assert_eq!(
            fs.write(Role::System, filler, n * BS, &[0; BLOCK_SIZE])
                .await?,
            BLOCK_SIZE
        );
        n += 1;
    }
    sb.block()
        .get_at_offset::<Superblock>(0)
        .check_accounting()?;
    fs.delete_entry(Role::System, filler).await?;
    assert_eq!(fs.empty_blocks().await?, full);
    Ok(())
}

enum Spec<'a> {
    Leaf(&'a [u64]),
    Node(Vec<(u64, Spec<'a>)>),
}

// Depth counts the entry/root as the first level.
fn spine(depth: usize, key: u64, data: &[u64]) -> Spec<'_> {
    (2..depth).fold(Spec::Leaf(data), |child, _| Spec::Node(vec![(key, child)]))
}

async fn root_shape(fs: &MotorFs, file: EntryId) -> Result<(bool, u8, u64)> {
    let entry = fs
        .block_cache()
        .get_block(EntryIdInternal::from(file).block_no())
        .await?;
    let entry_ref = entry.block();
    let root = entry_ref.get_at_offset::<RootNode>(BTREE_ROOT_OFFSET);
    assert!(root.is_root());
    let first_key = if root.num_keys > 0 { root.kv[0].key } else { 0 };
    Ok((root.is_leaf(), root.num_keys, first_key))
}

async fn build_children(fs: &mut MotorFs, children: &[(u64, Spec<'_>)]) -> Result<Vec<KV>> {
    let mut links = Vec::with_capacity(children.len());
    for &(key, ref spec) in children {
        let (kind, entries) = match spec {
            Spec::Leaf(keys) => {
                let mut entries = Vec::with_capacity(keys.len());
                for &key in *keys {
                    let mut txn = Txn::new_mut(fs);
                    let child_block_no = Superblock::allocate_block(&mut txn).await?;
                    {
                        let mut block = txn.get_empty_block_mut(child_block_no)?;
                        for (i, b) in block.block_mut()?.as_bytes_mut().iter_mut().enumerate() {
                            *b = resize_pat(key, i);
                        }
                    }
                    txn.commit().await?;
                    entries.push(KV {
                        key,
                        child_block_no,
                    });
                }
                (NonRootNode::KIND_LEAF, entries)
            }
            Spec::Node(children) => (0, Box::pin(build_children(fs, children)).await?),
        };
        let mut txn = Txn::new_mut(fs);
        let child_block_no = Superblock::allocate_block(&mut txn).await?;
        NonRootNode::init_block(&mut txn, child_block_no, kind, &entries)?;
        txn.commit().await?;
        links.push(KV {
            key,
            child_block_no,
        });
    }
    Ok(links)
}

async fn build_file(fs: &mut MotorFs, children: &[(u64, Spec<'_>)], size: u64) -> Result<EntryId> {
    let file = create_file(fs).await?;
    let id = EntryIdInternal::from(file);
    let before = fs.empty_blocks().await?;
    let links = build_children(fs, children).await?;
    let after = fs.empty_blocks().await?;
    let mut txn = Txn::new_mut(fs);
    {
        let mut entry = txn.get_block(id.block_no).await?;
        let mut entry_ref = entry.block_mut()?;
        let root = entry_ref.get_mut_at_offset::<RootNode>(BTREE_ROOT_OFFSET);
        root.num_keys = links.len() as u8;
        root.kind = RootNode::KIND_ROOT;
        root.kv[..links.len()].copy_from_slice(&links);
    }
    DirEntryBlock::increment_blocks_in_use(&mut txn, id.block_no, before - after).await?;
    DirEntryBlock::set_file_size_in_entry(&mut txn, id.block_no, size).await?;
    txn.commit().await?;
    Ok(file)
}

#[test]
fn split_headers() {
    run("split_headers", async |_, mut fs, _| {
        let file = create_file(&mut fs).await?;
        // Split the root and then its right child.
        resize_write_blocks(&mut fs, file, 368).await;
        let child_blocks: Vec<u64> = {
            let entry = fs
                .block_cache()
                .get_block(EntryIdInternal::from(file).block_no())
                .await?;
            let entry_ref = entry.block();
            let root = entry_ref.get_at_offset::<RootNode>(BTREE_ROOT_OFFSET);
            assert_eq!(root.num_keys, 3);
            root.kv[..3]
                .iter()
                .map(|kv| kv.child_block_no.as_u64())
                .collect()
        };
        for child_bn in child_blocks {
            let blk = fs.block_cache().get_block(child_bn).await?;
            let bh = *blk.block().get_at_offset::<BlockHeader>(0);
            assert_eq!(bh.block_type()?, BlockType::TreeNode);
        }
        Ok(())
    });
}

#[test]
fn empty_right_leaf_and_collapse() {
    run("empty_right_leaf", async |_, mut fs, full| {
        let file = create_file(&mut fs).await?;
        resize_write_blocks(&mut fs, file, 368).await;
        fs.resize(Role::System, file, 115 * BS).await?;
        assert_eq!(root_shape(&fs, file).await?, (false, 2, 0));
        for remaining in (107..=114).rev() {
            fs.resize(Role::System, file, remaining * BS).await?;
            resize_verify(&mut fs, file, remaining * BS).await;
            let expected = if remaining == 107 {
                (true, 107, 0)
            } else {
                (false, 1, 0)
            };
            assert_eq!(root_shape(&fs, file).await?, expected);
        }
        fs.delete_entry(Role::System, file).await?;
        drain(&mut fs, full).await
    });
}

#[test]
fn sparse_leading_hole() {
    // Sequential writes split the root at key 214. Removing the surviving
    // leaf then leaves a hole up to key 100, before the final size update.
    for (steps, end, used) in [
        (Some(0), 330, 233),
        (Some(1), 214, 116),
        (Some(2), 100, 1),
        (None, 50, 1),
    ] {
        for grow in [false, true] {
            run(
                &format!("sparse_hole_{end}_{grow}"),
                async |tag, mut fs, full| {
                    let file = create_file(&mut fs).await?;
                    let mut buf = [0_u8; BLOCK_SIZE];
                    for b in 100..330_u64 {
                        for (i, byte) in buf.iter_mut().enumerate() {
                            *byte = resize_pat(b, i);
                        }
                        assert_eq!(
                            fs.write(Role::System, file, b * BS, &buf).await?,
                            BLOCK_SIZE
                        );
                    }
                    let mut fs =
                        resize_and_reopen(tag, fs, file, 50 * BS, steps, full, used).await?;
                    assert_eq!(fs.metadata(Role::System, file).await?.size, end * BS);
                    for b in 0..end {
                        assert_eq!(
                            fs.read(Role::System, file, b * BS, &mut buf).await?,
                            BLOCK_SIZE
                        );
                        assert!(
                            buf.iter().enumerate().all(
                                |(i, &byte)| byte == if b < 100 { 0 } else { resize_pat(b, i) }
                            )
                        );
                    }
                    if grow {
                        fs.resize(Role::System, file, 330 * BS).await?;
                        for b in end..330 {
                            assert_eq!(
                                fs.read(Role::System, file, b * BS, &mut buf).await?,
                                BLOCK_SIZE
                            );
                            assert_eq!(buf, [0; BLOCK_SIZE]);
                        }
                    } else {
                        fs.resize(Role::System, file, 50 * BS).await?;
                        assert_eq!(fs.metadata(Role::System, file).await?.size, 50 * BS);
                        assert_eq!(fs.empty_blocks().await?, full - 1);
                        assert_eq!(fs.read(Role::System, file, 0, &mut buf).await?, BLOCK_SIZE);
                        assert_eq!(buf, [0; BLOCK_SIZE]);
                    }
                    fs.write(Role::System, file, 0, &[0x5c; BLOCK_SIZE]).await?;
                    fs.delete_entry(Role::System, file).await?;
                    drain(&mut fs, full).await
                },
            );
        }
    }
}

#[test]
fn interrupted_inline_collapse() {
    run("interrupt_inline", async |tag, mut fs, full| {
        let file = build_file(&mut fs, &[(0, spine(5, 0, &[0, 1, 2]))], 3 * BS).await?;
        let mut fs = resize_and_reopen(tag, fs, file, 128, Some(5), full, 6).await?;
        resize_verify(&mut fs, file, BS).await;
        fs.resize(Role::System, file, 128).await?;
        resize_verify(&mut fs, file, 128).await;
        assert_eq!(fs.empty_blocks().await?, full - 1);
        Ok(())
    });
}

#[test]
fn thin_spine_shrink() {
    for depth in [3, 4, 5, super::MAX_TREE_LEVELS] {
        run(&format!("spine_shrink_{depth}"), async |_, mut fs, full| {
            let file = build_file(&mut fs, &[(0, spine(depth, 0, &[0, 1]))], 2 * BS).await?;
            fs.resize(Role::System, file, BS).await?;
            assert_eq!(root_shape(&fs, file).await?, (false, 1, 0));
            resize_verify(&mut fs, file, BS).await;
            fs.test_remove_block_at_offset(file, 0).await?;
            assert_eq!(root_shape(&fs, file).await?, (true, 0, 0));
            fs.delete_entry(Role::System, file).await?;
            drain(&mut fs, full).await
        });
    }
}

#[test]
fn thin_spine_freelist_reopen() {
    for depth in [3, 4, 5, super::MAX_TREE_LEVELS] {
        run(
            &format!("spine_reopen_{depth}"),
            async |tag, mut fs, full| {
                let file = build_file(&mut fs, &[(0, spine(depth, 0, &[0, 1]))], 2 * BS).await?;
                fs.delete_entry(Role::System, file).await?;
                fs.flush().await?;
                drop(fs);
                let mut fs = open_fs(tag).await?;
                drain(&mut fs, full).await
            },
        );
    }
}

#[test]
fn sparse_spine_truncate() {
    for depth in [3, 4, 5, super::MAX_TREE_LEVELS] {
        run(&format!("spine_hole_{depth}"), async |_, mut fs, full| {
            let file = build_file(&mut fs, &[(0, spine(depth, 0, &[100, 101]))], 102 * BS).await?;
            fs.resize(Role::System, file, 50 * BS).await?;
            assert_eq!(fs.empty_blocks().await?, full - 1);
            fs.delete_entry(Role::System, file).await?;
            drain(&mut fs, full).await
        });
    }
}

#[test]
fn deep_truncate_and_regrow() {
    for depth in [5, super::MAX_TREE_LEVELS] {
        for size in [BS, BS + 19] {
            run(
                &format!("deep_cut_{depth}_{size}"),
                async |tag, mut fs, full| {
                    let file =
                        build_file(&mut fs, &[(0, spine(depth, 0, &[0, 1, 2, 3]))], 4 * BS).await?;
                    fs.resize(Role::System, file, size).await?;
                    fs.flush().await?;
                    drop(fs);
                    let mut fs = open_fs(tag).await?;
                    resize_verify(&mut fs, file, size).await;
                    assert_eq!(
                        fs.empty_blocks().await?,
                        full - depth as u64 - size.div_ceil(BS)
                    );
                    fs.resize(Role::System, file, 4 * BS).await?;
                    let mut pos = size;
                    while pos < 4 * BS {
                        let mut buf = [0xff; BLOCK_SIZE];
                        let len = (BS - pos % BS) as usize;
                        assert_eq!(
                            fs.read(Role::System, file, pos, &mut buf[..len]).await?,
                            len
                        );
                        assert!(buf[..len].iter().all(|&b| b == 0));
                        pos += len as u64;
                    }
                    fs.resize(Role::System, file, 128).await?;
                    resize_verify(&mut fs, file, 128).await;
                    assert_eq!(fs.empty_blocks().await?, full - 1);
                    fs.delete_entry(Role::System, file).await?;
                    drain(&mut fs, full).await
                },
            );
        }
    }
}

#[test]
fn invalid_truncate_path() {
    for (tag, depth) in [
        ("cycle", 5),
        ("journal", 5),
        ("key_cap", 2),
        ("leaf_key_cap", 2),
        ("too_deep", super::MAX_TREE_LEVELS + 1),
    ] {
        run(tag, async |_, mut fs, _| {
            let cap = crate::MAX_FILE_BLOCKS;
            let file = if tag == "key_cap" {
                build_file(
                    &mut fs,
                    &[
                        (0, spine(depth, 0, &[0, 1])),
                        (cap, spine(depth, cap, &[cap])),
                    ],
                    3 * BS,
                )
                .await?
            } else {
                let keys: &[u64] = if tag == "leaf_key_cap" {
                    &[0, 1, cap]
                } else {
                    &[0, 1, 2]
                };
                build_file(&mut fs, &[(0, spine(depth, 0, keys))], 3 * BS).await?
            };
            if depth == 5 {
                let id = EntryIdInternal::from(file).block_no;
                let journal = BlockNo::from_u64(fs.block_cache().pinned_blocks_start());
                let mut txn = Txn::new_mut(&mut fs);
                let mut block = txn.get_block(id).await?;
                block
                    .block_mut()?
                    .get_mut_at_offset::<RootNode>(BTREE_ROOT_OFFSET)
                    .kv[0]
                    .child_block_no = if tag == "cycle" { id } else { journal };
                txn.commit().await?;
            }
            let before = fs.empty_blocks().await?;
            let targets: &[u64] = match tag {
                "too_deep" => &[2 * BS, BS, 0],
                "leaf_key_cap" => &[BS],
                _ => &[BS, 0],
            };
            for &target in targets {
                let err = fs.resize(Role::System, file, target).await.unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
                assert_eq!(fs.metadata(Role::System, file).await?.size, 3 * BS);
                assert_eq!(fs.empty_blocks().await?, before);
            }
            if matches!(tag, "cycle" | "journal" | "too_deep") {
                let id = EntryIdInternal::from(file).block_no;
                let mut buf = [0_u8; 4];
                assert_eq!(
                    fs.read(Role::System, file, 0, &mut buf)
                        .await
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::InvalidData
                );
                let mut txn = Txn::new_mut(&mut fs);
                assert_eq!(
                    RootNode::first_child(&mut txn, id)
                        .await
                        .err()
                        .unwrap()
                        .kind(),
                    std::io::ErrorKind::InvalidData
                );
                assert_eq!(
                    RootNode::next_child(&mut txn, id, BTREE_ROOT_OFFSET, 0)
                        .await
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::InvalidData
                );
                assert_eq!(
                    RootNode::replace_link(&mut txn, id, 0, id, id)
                        .await
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::InvalidData
                );
            }
            if tag == "too_deep" {
                let err = fs
                    .write(Role::System, file, 3 * BS, &[1])
                    .await
                    .unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
                assert_eq!(fs.metadata(Role::System, file).await?.size, 3 * BS);
                assert_eq!(fs.empty_blocks().await?, before);
            }
            Ok(())
        });
    }
}

#[test]
fn undercounted_blocks() {
    run("undercount", async |_, mut fs, _| {
        let file = create_file(&mut fs).await?;
        resize_write_blocks(&mut fs, file, 3).await;
        let id = EntryIdInternal::from(file).block_no;
        let before = fs.empty_blocks().await?;
        // A leaf chop takes two blocks and a single-block shrink one: a
        // recorded count that cannot cover them must fail, not wrap.
        for (count, target) in [(1, BS), (0, 2 * BS)] {
            let mut txn = Txn::new_mut(&mut fs);
            let mut entry = txn.get_block(id).await?;
            entry
                .block_mut()?
                .get_mut_at_offset::<BlockHeader>(0)
                .set_blocks_in_use(count);
            txn.commit().await?;
            let err = fs.resize(Role::System, file, target).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            resize_verify(&mut fs, file, 3 * BS).await;
            assert_eq!(fs.empty_blocks().await?, before);
        }
        Ok(())
    });
}

#[test]
fn misrouted_child() {
    let wide_left: Vec<u64> = (0..109).collect();
    let wide_mid: Vec<u64> = (100..209).collect();
    let overlap_left: Vec<u64> = (0..130).collect();

    for (tag, del_key, children) in [
        (
            "misrouted_merge_left",
            250,
            vec![
                (0, Spec::Leaf(&[0, 1])),
                (100, Spec::Leaf(&[100, 101])),
                (200, Spec::Leaf(&[150, 250])),
            ],
        ),
        (
            "misrouted_rebalance_left",
            250,
            vec![
                (0, Spec::Leaf(&wide_left)),
                (150, Spec::Leaf(&[150, 151])),
                (200, Spec::Leaf(&[175, 250])),
            ],
        ),
        (
            "misrouted_rebalance_right",
            350,
            vec![
                (0, Spec::Leaf(&[0, 1])),
                (100, Spec::Leaf(&wide_mid)),
                (300, Spec::Leaf(&[50, 350])),
            ],
        ),
        (
            "misrouted_below_first_key",
            250,
            vec![
                (0, Spec::Node(vec![(0, Spec::Leaf(&[0, 1]))])),
                (
                    100,
                    Spec::Node(vec![
                        (100, Spec::Leaf(&[60, 61])),
                        (200, Spec::Leaf(&[50, 250])),
                    ]),
                ),
            ],
        ),
        (
            "misrouted_overlap",
            250,
            vec![
                (0, Spec::Leaf(&overlap_left)),
                (100, Spec::Leaf(&[120, 250])),
            ],
        ),
    ] {
        run(tag, async move |_, mut fs, _| {
            let expected_root_keys = children.len() as u8;
            let file = build_file(&mut fs, &children, (del_key + 1) * BS).await?;
            let before = fs.empty_blocks().await?;
            let err = fs
                .test_remove_block_at_offset(file, del_key * BS)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(root_shape(&fs, file).await?, (false, expected_root_keys, 0));
            assert_eq!(fs.empty_blocks().await?, before);
            let mut buf = [0; BLOCK_SIZE];
            assert_eq!(
                fs.read(Role::System, file, del_key * BS, &mut buf).await?,
                BLOCK_SIZE
            );
            assert!(
                buf.iter()
                    .enumerate()
                    .all(|(i, &b)| b == resize_pat(del_key, i))
            );
            Ok(())
        });
    }
}

#[test]
fn invalid_inline_spine() {
    run("invalid_inline", async |_, mut fs, _| {
        let file = build_file(&mut fs, &[(0, spine(5, 0, &[1]))], BS).await?;
        let before = fs.empty_blocks().await?;
        let err = fs.resize(Role::System, file, 128).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(fs.metadata(Role::System, file).await?.size, BS);
        assert_eq!(fs.empty_blocks().await?, before);
        Ok(())
    });
}

#[test]
fn deep_spare_block() {
    for keys in [&[0_u64][..], &[0, 1]] {
        run(
            &format!("deep_spare_{}", keys.len()),
            async |_, mut fs, full| {
                let file = build_file(
                    &mut fs,
                    &[(0, spine(super::MAX_TREE_LEVELS, 0, keys))],
                    2 * BS,
                )
                .await?;
                fs.resize(Role::System, file, 0).await?;
                assert_eq!(fs.empty_blocks().await?, full - 1);
                fs.delete_entry(Role::System, file).await?;
                drain(&mut fs, full).await
            },
        );
    }
}

async fn verify_first_slot(fs: &mut MotorFs, file: EntryId, keys: &[u64]) -> Result<()> {
    let mut buf = [0xff; BLOCK_SIZE];
    assert_eq!(fs.read(Role::System, file, 0, &mut buf).await?, BLOCK_SIZE);
    assert_eq!(buf, [0; BLOCK_SIZE]);
    resize_write_blocks(fs, file, 1).await;
    for &k in keys {
        assert_eq!(
            fs.read(Role::System, file, k * BS, &mut buf).await?,
            BLOCK_SIZE
        );
        assert!(buf.iter().enumerate().all(|(i, &b)| b == resize_pat(k, i)));
    }
    fs.delete_entry(Role::System, file).await
}

#[test]
fn lower_leftmost_bounds() {
    for depth in [3, 4, 5, super::MAX_TREE_LEVELS] {
        run(
            &format!("lower_leftmost_{depth}"),
            async |_, mut fs, full| {
                let file = build_file(
                    &mut fs,
                    &[
                        (0, spine(depth, 0, &[10])),
                        (500, spine(depth, 500, &[500, 501])),
                    ],
                    502 * BS,
                )
                .await?;
                fs.test_remove_block_at_offset(file, 10 * BS).await?;
                verify_first_slot(&mut fs, file, &[0, 500, 501]).await?;
                drain(&mut fs, full).await?;

                // Deleting the un-shrunk 2-branch tree directly onto `freelist_head`
                // forces `reallocate_first_block` to unlink the left spine AND lower
                // the right spine's internal keys inside a single allocating `Txn`.
                let orphan = build_file(
                    &mut fs,
                    &[
                        (0, spine(depth, 0, &[10])),
                        (500, spine(depth, 500, &[500, 501])),
                    ],
                    502 * BS,
                )
                .await?;
                fs.delete_entry(Role::System, orphan).await?;
                drain(&mut fs, full).await
            },
        );
    }
}

#[test]
fn internal_merge_and_root_collapse() {
    run("internal_merge", async |_, mut fs, full| {
        let merged = build_file(
            &mut fs,
            &[
                (
                    0,
                    Spec::Node(vec![(0, Spec::Leaf(&[0, 1])), (2, Spec::Leaf(&[2, 3]))]),
                ),
                (
                    4,
                    Spec::Node(vec![(4, Spec::Leaf(&[4, 5])), (6, Spec::Leaf(&[6]))]),
                ),
            ],
            7 * BS,
        )
        .await?;
        for (blocks, expected_root) in [
            (6_u64, (false, 1, 0)),
            (5, (false, 2, 0)),
            (4, (false, 1, 0)),
            (3, (true, 3, 0)),
        ] {
            fs.resize(Role::System, merged, blocks * BS).await?;
            resize_verify(&mut fs, merged, blocks * BS).await;
            assert_eq!(root_shape(&fs, merged).await?, expected_root);
        }
        fs.delete_entry(Role::System, merged).await?;
        drain(&mut fs, full).await
    });
}

#[test]
fn lower_grandchild_on_root_collapse() {
    run("lower_grandchild", async |_, mut fs, full| {
        // An intermediate orphan node can have a higher first key than the root.
        let orphan_like = build_file(
            &mut fs,
            &[(
                0,
                Spec::Node(vec![
                    (200, Spec::Node(vec![(200, Spec::Leaf(&[200]))])),
                    (300, Spec::Node(vec![(300, Spec::Leaf(&[300]))])),
                ]),
            )],
            301 * BS,
        )
        .await?;
        fs.test_remove_block_at_offset(orphan_like, 200 * BS)
            .await?;
        assert_eq!(root_shape(&fs, orphan_like).await?, (false, 1, 0));
        verify_first_slot(&mut fs, orphan_like, &[0, 300]).await?;
        drain(&mut fs, full).await
    });
}
