//! IO subsystem (sys-io) API.

pub mod api_fs;
pub mod api_ip_device;
pub mod api_net;
pub mod api_vsock;

#[cfg(feature = "std")]
pub mod icmp;

#[cfg(feature = "std")]
pub mod stats;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::io_channel::{self, IoPage, Msg, PAGE_SIZE, Sender};
    use alloc::vec::Vec;
    use moto_rt::Error;

    const LEN: u32 = (2 * PAGE_SIZE + 1) as u32;

    async fn check_list(
        from: &Sender,
        to: &Sender,
        encode: impl Fn(Vec<IoPage>) -> Msg,
        consume: impl Fn(Msg, &Sender),
    ) {
        let held = to.alloc_page(1).await.unwrap();
        for position in 0..3 {
            for duplicate in [false, true] {
                let mut msg = encode(from.alloc_pages(3, 7).await.unwrap());
                let ids = msg.payload.shared_pages_mut();
                // Return the displaced donation, then substitute either a
                // local slot or a second reference to one of the donations.
                drop(to.get_remote_page(ids[position]).unwrap());
                ids[position] = if duplicate {
                    ids[(position + 1) % 3]
                } else {
                    ids[0] ^ (1 << 15)
                };
                consume(msg, to);
                for mask in [1, 2, 4] {
                    assert!(from.may_alloc_page(mask));
                }
                assert!(!to.may_alloc_page(1));
            }
        }
        drop(held);
    }

    #[test]
    fn rejected_page_lists_release_each_donation_once() {
        crate::async_runtime::LocalRuntime::new().block_on(async {
            let listener = io_channel::listen("sdk_page_lists");
            let (client, _rx) = io_channel::connect("sdk_page_lists").unwrap();
            let (server, _requests) = listener.await.unwrap();
            let write = |pages| api_fs::write_multi_msg_encode(1, 0, LEN, pages);
            check_list(&client, &server, write, |msg, to| {
                assert_eq!(
                    api_fs::write_multi_msg_decode(msg, to).err(),
                    Some(Error::InvalidArgument)
                );
            })
            .await;
            check_list(&client, &server, write, |msg, to| {
                api_fs::release_donated_pages(&msg, to)
            })
            .await;
            check_list(
                &server,
                &client,
                |pages| api_fs::read_multi_resp_encode(1, LEN, pages),
                |msg, to| {
                    assert_eq!(
                        api_fs::read_multi_resp_decode(msg, to).err(),
                        Some(Error::InvalidArgument)
                    );
                },
            )
            .await;
            let pages = server.alloc_pages(2, 3).await.unwrap();
            let invalid = api_fs::read_multi_resp_encode(1, LEN, pages);
            assert_eq!(
                api_fs::read_multi_resp_decode(invalid, &client).err(),
                Some(Error::InvalidData)
            );
            assert!(server.may_alloc_page(1) && server.may_alloc_page(2));

            let ids =
                |pages: Vec<IoPage>| pages.into_iter().map(IoPage::into_u16).collect::<Vec<_>>();
            let tcp = |pages| api_net::tcp_stream_tx_multi_msg(1, &ids(pages), LEN, 0);
            check_list(&client, &server, tcp, |msg, to| {
                assert_eq!(
                    api_net::tcp_stream_tx_multi_decode(&msg, to).err(),
                    Some(Error::InvalidArgument)
                );
            })
            .await;
            let vsock = |pages| api_vsock::stream_tx_multi_msg(1, &ids(pages), LEN, 0);
            check_list(&client, &server, vsock, |msg, to| {
                assert_eq!(
                    api_vsock::stream_tx_multi_decode(&msg, to).err(),
                    Some(Error::InvalidArgument)
                );
            })
            .await;
            check_list(&client, &server, vsock, |msg, to| {
                api_vsock::release_donated_pages(&msg, to)
            })
            .await;
        });
    }
}
