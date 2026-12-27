//! Offline credential replacement; secrets are never included in diagnostics.

mod bare_toml;
pub(crate) mod credentials;
pub(crate) mod image;

use std::ffi::OsString;
use std::io;
use std::path::Path;

pub(crate) enum Input<'a> {
    Password(&'a str),
    LoginKey(&'a Path),
    HostKey(&'a Path),
    Tls(&'a Path),
}

/// Which login a password or a login key is for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Selector<'a> {
    Default,
    Existing(&'a str),
    New(&'a str),
}

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn usage() -> io::Error {
    invalid("expected [--ssh-user NAME | --ssh-new-user NAME] with --ssh-password PWD or --ssh-key PUBLIC_KEY_FILE, or one of --ssh-server-key KEY_FILE or --ssl-keys DIR, and -i IMAGE")
}

/// Parses `(OPTION VALUE)` pairs in any order: exactly one credential option,
/// one `-i`, and at most one user selector, which only user credentials take.
fn parse<'a>(args: &'a [&'a str]) -> io::Result<(Input<'a>, Selector<'a>, &'a Path)> {
    let mut input = None;
    let mut image = None;
    let mut selector = None;
    for pair in args.chunks(2) {
        let [option, value] = pair else {
            return Err(usage());
        };
        let parsed = match *option {
            "-i" => {
                if image.replace(Path::new(*value)).is_some() {
                    return Err(usage());
                }
                continue;
            }
            "--ssh-user" | "--ssh-new-user" => {
                credentials::validate_user_name(value)?;
                let chosen = if *option == "--ssh-user" {
                    Selector::Existing(value)
                } else {
                    Selector::New(value)
                };
                if selector.replace(chosen).is_some() {
                    return Err(usage());
                }
                continue;
            }
            "--ssh-password" => {
                credentials::validate_password(value)?;
                Input::Password(value)
            }
            "--ssh-key" => Input::LoginKey(Path::new(*value)),
            "--ssh-server-key" => Input::HostKey(Path::new(*value)),
            "--ssl-keys" => Input::Tls(Path::new(*value)),
            _ => return Err(usage()),
        };
        if input.replace(parsed).is_some() {
            return Err(usage());
        }
    }
    let (input, image) = input.zip(image).ok_or_else(usage)?;
    if selector.is_some() && matches!(input, Input::HostKey(_) | Input::Tls(_)) {
        return Err(usage());
    }
    Ok((input, selector.unwrap_or(Selector::Default), image))
}

pub(super) fn run(args: &[OsString]) -> io::Result<()> {
    let args = args
        .iter()
        .map(|arg| {
            arg.to_str()
                .ok_or_else(|| invalid("set arguments must be UTF-8"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let (input, selector, image) = parse(&args)?;
    let credentials = credentials::Credentials::read(input, selector)?;
    image::update(image, &[credentials])
}
