use super::{Fixture, TestClient, block_on};
use russh_sftp::client::{RawSftpSession, error::Error};
use russh_sftp::protocol::{FileAttributes, OpenFlags, Packet, StatusCode};
use std::fs;
use std::os::unix::fs::PermissionsExt;

const RENAME: &str = "posix-rename@openssh.com";

async fn start(session: &russh::client::Handle<TestClient>) -> RawSftpSession {
    let channel = session.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = RawSftpSession::new(channel.into_stream());
    let version = sftp.init().await.unwrap();
    assert_eq!(
        version.extensions.get(RENAME).map(String::as_str),
        Some("1")
    );
    sftp
}

fn mode(permissions: u32) -> FileAttributes {
    FileAttributes {
        permissions: Some(permissions),
        ..FileAttributes::empty()
    }
}

fn expect_status(error: Error, expected: StatusCode) {
    let Error::Status(status) = error else {
        panic!("expected {expected:?}, got {error:?}");
    };
    assert_eq!(status.status_code, expected);
}

#[test]
fn realpath_and_rename() {
    let fixture = Fixture::start();
    block_on(async {
        let session = fixture.connect().await;
        let sftp = start(&session).await;
        let root = fixture.root.canonicalize().unwrap();
        let relative = sftp.realpath("./missing//../target/").await.unwrap();
        assert_eq!(
            relative.files[0].filename,
            root.join("target").to_string_lossy()
        );
        let absolute = sftp.realpath("/missing/../..").await.unwrap();
        assert_eq!(absolute.files[0].filename, "/");

        fs::write(root.join("source"), b"replacement").unwrap();
        fs::write(root.join("target"), b"original").unwrap();
        expect_status(
            sftp.rename("source", "target").await.unwrap_err(),
            StatusCode::Failure,
        );
        assert_eq!(fs::read(root.join("target")).unwrap(), b"original");
        let paths = russhd::sftp_extensions::encode_posix_rename("source", "target");
        for (request, data, expected) in [
            (RENAME, paths, StatusCode::Ok),
            ("unknown@example.com", Vec::new(), StatusCode::OpUnsupported),
            (RENAME, vec![0], StatusCode::BadMessage),
        ] {
            let Packet::Status(status) = sftp.extended(request, data).await.unwrap() else {
                panic!("expected a status for {request}");
            };
            assert_eq!(status.status_code, expected);
        }
        assert_eq!(fs::read(root.join("target")).unwrap(), b"replacement");
        expect_status(
            sftp.rename("source", "other").await.unwrap_err(),
            StatusCode::NoSuchFile,
        );
    });
}

#[test]
fn upload_offsets_append_and_deferred_modes() {
    let fixture = Fixture::start();
    let path = fixture.root.join("upload");
    fs::write(&path, b"previous contents must be truncated").unwrap();
    let installed = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    block_on(async {
        let session = fixture.connect().await;
        let sftp = start(&session).await;
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
        let handle = sftp
            .open("upload", flags, mode(0o755))
            .await
            .unwrap()
            .handle;
        assert_eq!(installed(), 0o600);
        sftp.write(&handle, 6, b"world".to_vec()).await.unwrap();
        sftp.write(&handle, 0, b"hello ".to_vec()).await.unwrap();
        sftp.close(&handle).await.unwrap();
        assert_eq!(installed(), 0o755);
        assert_eq!(fs::read(&path).unwrap(), b"hello world");
        expect_status(
            sftp.write(&handle, 0, vec![1]).await.unwrap_err(),
            StatusCode::BadMessage,
        );
        expect_status(
            sftp.fstat(&handle).await.unwrap_err(),
            StatusCode::BadMessage,
        );

        let flags = OpenFlags::WRITE | OpenFlags::APPEND;
        let handle = sftp
            .open("upload", flags, mode(0o750))
            .await
            .unwrap()
            .handle;
        sftp.setstat("upload", mode(0o640)).await.unwrap();
        assert_eq!(installed(), 0o600);
        sftp.write(&handle, 0, b"!".to_vec()).await.unwrap();
        sftp.close(handle).await.unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"hello world!");
        assert_eq!(installed(), 0o640);

        let handle = sftp
            .open("upload", OpenFlags::WRITE, mode(0o400))
            .await
            .unwrap()
            .handle;
        let attrs = FileAttributes {
            size: Some(5),
            atime: Some(1_700_000_000),
            mtime: Some(1_700_000_001),
            ..FileAttributes::empty()
        };
        sftp.fsetstat(&handle, attrs).await.unwrap();
        assert_eq!(sftp.fstat(&handle).await.unwrap().attrs.size, Some(5));
        assert_eq!(installed(), 0o600);
        let unsupported = FileAttributes {
            uid: Some(1000),
            ..FileAttributes::empty()
        };
        expect_status(
            sftp.fsetstat(&handle, unsupported).await.unwrap_err(),
            StatusCode::OpUnsupported,
        );
        sftp.close(handle).await.unwrap();
        assert_eq!(installed(), 0o400);
        assert_eq!(fs::read(&path).unwrap(), b"hello");

        let handle = sftp
            .open("upload", OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap()
            .handle;
        sftp.fsetstat(&handle, mode(0o750)).await.unwrap();
        assert_eq!(installed(), 0o750);
        sftp.close(handle).await.unwrap();
    });
}
