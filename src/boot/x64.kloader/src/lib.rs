//! This is both the production Rust core and the Verus verification root.
#![no_std]

mod acpi;
pub mod boot;
pub mod cpu;
pub mod elf;
pub mod image;
pub mod layout;
pub mod loader;
pub mod mailbox;
pub mod mapping;
pub mod stacks;

pub use boot::{boot, Inputs, Platform, ReadRam, Trampoline};

#[cfg(test)]
mod kernel_tests;

#[cfg(test)]
mod entry_tests;

#[cfg(test)]
mod boot_tests;
