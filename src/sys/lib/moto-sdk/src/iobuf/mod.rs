//! [`IoBuf`] owns a fixed allocation of initialized bytes. On Motor OS,
//! `VirtioIoBuf` adds the physical addresses a virtio device needs.

use core::{alloc::Layout, ptr::NonNull};

#[cfg(target_os = "motor")]
mod virtio;
#[cfg(target_os = "motor")]
pub use virtio::VirtioIoBuf;

pub struct IoBuf {
    ptr: NonNull<u8>,
    layout: Layout,
    len: usize,
}

impl Drop for IoBuf {
    fn drop(&mut self) {
        // SAFETY: The layout is unchanged even when the visible length changes.
        unsafe { alloc::alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

impl IoBuf {
    /// A zeroed buffer with capacity and alignment both equal to `size`.
    /// Panics unless `size` is a nonzero power of two.
    pub fn new_from_size_align(size: usize) -> Option<Self> {
        Self::with_alignment(size, size)
    }

    fn with_alignment(size: usize, align: usize) -> Option<Self> {
        assert!(size.is_power_of_two());
        let layout = Layout::from_size_align(size, align).ok()?;
        // SAFETY: Size is nonzero. Even after a shrink, set_len may expose
        // any byte up to capacity, so initialize the entire allocation.
        let ptr = NonNull::new(unsafe { alloc::alloc::alloc_zeroed(layout) })?;
        Some(Self {
            ptr,
            layout,
            len: size,
        })
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn capacity(&self) -> usize {
        self.layout.size()
    }

    pub fn set_len(&mut self, len: usize) {
        assert!(
            len <= self.capacity(),
            "IoBuf::set_len: {len} > {}",
            self.capacity()
        );
        self.len = len;
    }

    pub fn raw_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    pub fn raw_ptr_mut(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    pub fn clear(&mut self) {
        self.len = self.capacity();
        AsMut::<[u8]>::as_mut(self).fill(0);
    }
}

impl AsRef<[u8]> for IoBuf {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: The buffer owns capacity initialized bytes and len <= capacity.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl AsMut<[u8]> for IoBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: As in as_ref, with exclusive access to the buffer.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl AsRef<IoBuf> for IoBuf {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl AsMut<IoBuf> for IoBuf {
    fn as_mut(&mut self) -> &mut Self {
        self
    }
}
