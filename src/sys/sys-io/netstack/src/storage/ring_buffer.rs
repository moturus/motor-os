// Some of the functions in ring buffer is marked as #[must_use]. It notes that
// these functions may have side effects, and it's implemented by [RFC 1940].
// [RFC 1940]: https://github.com/rust-lang/rust/issues/43302

use alloc::vec::Vec;
use core::cmp;

use crate::storage::Resettable;

use super::{Empty, Full};

/// A ring buffer.
///
/// This ring buffer implementation provides many ways to interact with it:
///
///   * Enqueueing or dequeueing one element from corresponding side of the buffer;
///   * Enqueueing or dequeueing a slice of elements from corresponding side of the buffer;
///   * Accessing allocated and unallocated areas directly.
///
/// It is also zero-copy; all methods provide references into the buffer's storage.
/// Note that all references are mutable; it is considered more important to allow
/// in-place processing than to protect from accidental mutation.
///
/// This implementation is suitable for both simple uses such as a FIFO queue
/// of UDP packets, and advanced ones such as a TCP reassembly buffer.
#[derive(Debug)]
pub struct RingBuffer<T> {
    storage: Vec<T>,
    read_at: usize,
    length: usize,
}

impl<T> RingBuffer<T> {
    /// Create a ring buffer with the given storage.
    pub fn new(storage: Vec<T>) -> RingBuffer<T> {
        RingBuffer {
            storage,
            read_at: 0,
            length: 0,
        }
    }

    /// Fallibly allocate a ring buffer of `capacity` default elements.
    ///
    /// Returns `None` instead of aborting on OOM.
    pub fn try_new(capacity: usize) -> Option<RingBuffer<T>>
    where
        T: Clone + Default,
    {
        let mut storage = Vec::new();
        if capacity > 0 {
            storage.try_reserve_exact(capacity).ok()?;
            storage.resize(capacity, T::default());
        }
        Some(RingBuffer::new(storage))
    }

    /// Clear the ring buffer.
    pub fn clear(&mut self) {
        self.read_at = 0;
        self.length = 0;
    }

    /// Return the maximum number of elements in the ring buffer.
    pub fn capacity(&self) -> usize {
        self.storage.len()
    }

    /// Clear the ring buffer, and reset every element.
    pub fn reset(&mut self)
    where
        T: Resettable,
    {
        self.clear();
        for elem in self.storage.iter_mut() {
            elem.reset();
        }
    }

    /// Grow the ring buffer to `new_capacity` elements in place.
    ///
    /// Growth is only defined for an empty ring: with no unconsumed
    /// elements there is nothing to relocate, so the storage can simply be
    /// extended. Callers that may hold data must drain first.
    ///
    /// Returns `false`, with the ring unchanged, if the memory cannot be had:
    /// sys-io must survive a refusal at the memory floor.
    ///
    /// # Panics
    /// Panics if the ring is not empty or if `new_capacity` is smaller than
    /// the current capacity (shrinking is not supported).
    #[must_use]
    pub fn grow_to(&mut self, new_capacity: usize) -> bool
    where
        T: Clone + Default,
    {
        assert!(self.is_empty(), "grow_to on a non-empty ring");
        assert!(
            new_capacity >= self.capacity(),
            "grow_to cannot shrink the ring"
        );
        if new_capacity == self.capacity() {
            return true;
        }
        // Reserve first: `resize` aborts the process when refused.
        if self
            .storage
            .try_reserve_exact(new_capacity - self.storage.len())
            .is_err()
        {
            return false;
        }
        self.storage.resize(new_capacity, T::default());
        self.read_at = 0;
        true
    }

    /// Shrink an empty ring buffer to `new_capacity` elements, freeing the
    /// excess allocation. The shrink mirror of [`RingBuffer::grow_to`].
    ///
    /// # Panics
    /// Panics if the ring is not empty or if `new_capacity` is larger than
    /// the current capacity (growing is [`RingBuffer::grow_to`]'s job).
    pub fn release_to(&mut self, new_capacity: usize)
    where
        T: Clone + Default,
    {
        assert!(self.is_empty(), "release_to on a non-empty ring");
        assert!(
            new_capacity <= self.capacity(),
            "release_to cannot grow the ring"
        );
        if new_capacity == self.capacity() {
            return;
        }
        // Drop the old backing first so physical pages return without
        // requiring `old + new` peak RAM or copying dead bytes.
        self.storage = Vec::new();
        if new_capacity > 0 && self.storage.try_reserve_exact(new_capacity).is_ok() {
            self.storage.resize(new_capacity, T::default());
        }
        self.read_at = 0;
    }

    /// Append `slices` in order to the ring, growing its backing fallibly if
    /// needed.
    ///
    /// When the combined length fits in the current window, writes in place
    /// with zero allocation. Otherwise reserves a contiguous buffer of
    /// `len + total` fallibly in one allocation, copies existing allocated
    /// elements followed by `slices`, and swaps the storage. Returns `false`,
    /// leaving the ring unchanged, on arithmetic overflow or OOM.
    #[must_use]
    pub fn try_append_slices<'a, I>(&mut self, slices: I) -> bool
    where
        T: Copy + 'a,
        I: IntoIterator<Item = &'a [T]>,
        I::IntoIter: Clone,
    {
        let iter = slices.into_iter();
        let Some(total) = iter
            .clone()
            .try_fold(0usize, |acc, slice| acc.checked_add(slice.len()))
        else {
            return false;
        };
        if total == 0 {
            return true;
        }
        if total <= self.window() {
            for slice in iter {
                if !slice.is_empty() {
                    let written = self.enqueue_slice(slice);
                    debug_assert_eq!(written, slice.len());
                }
            }
            return true;
        }
        let Some(new_cap) = self.len().checked_add(total) else {
            return false;
        };
        let mut new_storage = Vec::new();
        if new_storage.try_reserve_exact(new_cap).is_err() {
            return false;
        }
        let first = self.get_allocated(0, self.len());
        let second = self.get_allocated(first.len(), self.len() - first.len());
        new_storage.extend_from_slice(first);
        new_storage.extend_from_slice(second);
        for slice in iter {
            if slice.len() > new_cap - new_storage.len() {
                return false;
            }
            new_storage.extend_from_slice(slice);
        }
        if new_storage.len() != new_cap {
            return false;
        }
        self.storage = new_storage;
        self.read_at = 0;
        self.length = new_cap;
        true
    }

    /// Append `tail` to the ring, growing its backing fallibly if needed.
    #[must_use]
    pub fn try_append_slice(&mut self, tail: &[T]) -> bool
    where
        T: Copy,
    {
        self.try_append_slices(core::iter::once(tail))
    }

    /// Return the current number of elements in the ring buffer.
    pub fn len(&self) -> usize {
        self.length
    }

    /// Return the number of elements that can be added to the ring buffer.
    pub fn window(&self) -> usize {
        self.capacity() - self.len()
    }

    /// Return the largest number of elements that can be added to the buffer
    /// without wrapping around (i.e. in a single `enqueue_many` call).
    pub fn contiguous_window(&self) -> usize {
        cmp::min(self.window(), self.capacity() - self.get_idx(self.length))
    }

    /// Query whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Query whether the buffer is full.
    pub fn is_full(&self) -> bool {
        self.window() == 0
    }

    /// Shorthand for `(self.read + idx) % self.capacity()` with an
    /// additional check to ensure that the capacity is not zero.
    fn get_idx(&self, idx: usize) -> usize {
        let len = self.capacity();
        if len > 0 {
            (self.read_at + idx) % len
        } else {
            0
        }
    }

    /// Shorthand for `(self.read + idx) % self.capacity()` with no
    /// additional checks to ensure the capacity is not zero.
    fn get_idx_unchecked(&self, idx: usize) -> usize {
        (self.read_at + idx) % self.capacity()
    }
}

/// This is the "discrete" ring buffer interface: it operates with single elements,
/// and boundary conditions (empty/full) are errors.
impl<T> RingBuffer<T> {
    /// Call `f` with a single buffer element, and enqueue the element if `f`
    /// returns successfully, or return `Err(Full)` if the buffer is full.
    pub fn enqueue_one_with<'b, R, E, F>(&'b mut self, f: F) -> Result<Result<R, E>, Full>
    where
        F: FnOnce(&'b mut T) -> Result<R, E>,
    {
        if self.is_full() {
            return Err(Full);
        }

        let index = self.get_idx_unchecked(self.length);
        let res = f(&mut self.storage[index]);
        if res.is_ok() {
            self.length += 1;
        }
        Ok(res)
    }

    /// Enqueue a single element into the buffer, and return a reference to it,
    /// or return `Err(Full)` if the buffer is full.
    ///
    /// This function is a shortcut for `ring_buf.enqueue_one_with(Ok)`.
    pub fn enqueue_one(&mut self) -> Result<&mut T, Full> {
        self.enqueue_one_with(Ok)?
    }

    /// Call `f` with a single buffer element, and dequeue the element if `f`
    /// returns successfully, or return `Err(Empty)` if the buffer is empty.
    pub fn dequeue_one_with<'b, R, E, F>(&'b mut self, f: F) -> Result<Result<R, E>, Empty>
    where
        F: FnOnce(&'b mut T) -> Result<R, E>,
    {
        if self.is_empty() {
            return Err(Empty);
        }

        let next_at = self.get_idx_unchecked(1);
        let res = f(&mut self.storage[self.read_at]);

        if res.is_ok() {
            self.length -= 1;
            self.read_at = next_at;
        }
        Ok(res)
    }

    /// Dequeue an element from the buffer, and return a reference to it,
    /// or return `Err(Empty)` if the buffer is empty.
    ///
    /// This function is a shortcut for `ring_buf.dequeue_one_with(Ok)`.
    pub fn dequeue_one(&mut self) -> Result<&mut T, Empty> {
        self.dequeue_one_with(Ok)?
    }
}

/// This is the "continuous" ring buffer interface: it operates with element slices,
/// and boundary conditions (empty/full) simply result in empty slices.
impl<T> RingBuffer<T> {
    /// Call `f` with the largest contiguous slice of unallocated buffer elements,
    /// and enqueue the amount of elements returned by `f`.
    ///
    /// # Panics
    /// This function panics if the amount of elements returned by `f` is larger
    /// than the size of the slice passed into it.
    pub fn enqueue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [T]) -> (usize, R),
    {
        if self.length == 0 {
            // Ring is currently empty. Reset `read_at` to optimize
            // for contiguous space.
            self.read_at = 0;
        }

        let write_at = self.get_idx(self.length);
        let max_size = self.contiguous_window();
        let (size, result) = f(&mut self.storage[write_at..write_at + max_size]);
        assert!(size <= max_size);
        self.length += size;
        (size, result)
    }

    /// Enqueue a slice of elements up to the given size into the buffer,
    /// and return a reference to them.
    ///
    /// This function may return a slice smaller than the given size
    /// if the free space in the buffer is not contiguous.
    #[must_use]
    pub fn enqueue_many(&mut self, size: usize) -> &mut [T] {
        self.enqueue_many_with(|buf| {
            let size = cmp::min(size, buf.len());
            (size, &mut buf[..size])
        })
        .1
    }

    /// Enqueue as many elements from the given slice into the buffer as possible,
    /// and return the amount of elements that could fit.
    #[must_use]
    pub fn enqueue_slice(&mut self, data: &[T]) -> usize
    where
        T: Copy,
    {
        let (size_1, data) = self.enqueue_many_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            buf[..size].copy_from_slice(&data[..size]);
            (size, &data[size..])
        });
        let (size_2, ()) = self.enqueue_many_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            buf[..size].copy_from_slice(&data[..size]);
            (size, ())
        });
        size_1 + size_2
    }

    /// Call `f` with the largest contiguous slice of allocated buffer elements,
    /// and dequeue the amount of elements returned by `f`.
    ///
    /// # Panics
    /// This function panics if the amount of elements returned by `f` is larger
    /// than the size of the slice passed into it.
    pub fn dequeue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [T]) -> (usize, R),
    {
        let capacity = self.capacity();
        let max_size = cmp::min(self.len(), capacity - self.read_at);
        let (size, result) = f(&mut self.storage[self.read_at..self.read_at + max_size]);
        assert!(size <= max_size);
        self.read_at = if capacity > 0 {
            (self.read_at + size) % capacity
        } else {
            0
        };
        self.length -= size;
        (size, result)
    }

    /// Dequeue a slice of elements up to the given size from the buffer,
    /// and return a reference to them.
    ///
    /// This function may return a slice smaller than the given size
    /// if the allocated space in the buffer is not contiguous.
    #[must_use]
    pub fn dequeue_many(&mut self, size: usize) -> &mut [T] {
        self.dequeue_many_with(|buf| {
            let size = cmp::min(size, buf.len());
            (size, &mut buf[..size])
        })
        .1
    }

    /// Dequeue as many elements from the buffer into the given slice as possible,
    /// and return the amount of elements that could fit.
    #[must_use]
    pub fn dequeue_slice(&mut self, data: &mut [T]) -> usize
    where
        T: Copy,
    {
        let (size_1, data) = self.dequeue_many_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            data[..size].copy_from_slice(&buf[..size]);
            (size, &mut data[size..])
        });
        let (size_2, ()) = self.dequeue_many_with(|buf| {
            let size = cmp::min(buf.len(), data.len());
            data[..size].copy_from_slice(&buf[..size]);
            (size, ())
        });
        size_1 + size_2
    }
}

/// This is the "random access" ring buffer interface: it operates with element slices,
/// and allows to access elements of the buffer that are not adjacent to its head or tail.
impl<T> RingBuffer<T> {
    /// Return the largest contiguous slice of unallocated buffer elements starting
    /// at the given offset past the last allocated element, and up to the given size.
    #[must_use]
    pub fn get_unallocated(&mut self, offset: usize, mut size: usize) -> &mut [T] {
        let start_at = self.get_idx(self.length + offset);
        // We can't access past the end of unallocated data.
        if offset > self.window() {
            return &mut [];
        }
        // We can't enqueue more than there is free space.
        let clamped_window = self.window() - offset;
        if size > clamped_window {
            size = clamped_window
        }
        // We can't contiguously enqueue past the end of the storage.
        let until_end = self.capacity() - start_at;
        if size > until_end {
            size = until_end
        }

        &mut self.storage[start_at..start_at + size]
    }

    /// Write as many elements from the given slice into unallocated buffer elements
    /// starting at the given offset past the last allocated element, and return
    /// the amount written.
    #[must_use]
    pub fn write_unallocated(&mut self, offset: usize, data: &[T]) -> usize
    where
        T: Copy,
    {
        let (size_1, offset, data) = {
            let slice = self.get_unallocated(offset, data.len());
            let slice_len = slice.len();
            slice.copy_from_slice(&data[..slice_len]);
            (slice_len, offset + slice_len, &data[slice_len..])
        };
        let size_2 = {
            let slice = self.get_unallocated(offset, data.len());
            let slice_len = slice.len();
            slice.copy_from_slice(&data[..slice_len]);
            slice_len
        };
        size_1 + size_2
    }

    /// Enqueue the given number of unallocated buffer elements.
    ///
    /// # Panics
    /// Panics in debug builds if the number of elements given exceeds the number of
    /// unallocated elements. Release builds enqueue only the unallocated elements
    /// instead: publishing elements that were never written would expose stale
    /// buffer contents, and aborting a networking stack over a miscomputed length
    /// is worse than dropping the data.
    pub fn enqueue_unallocated(&mut self, count: usize) {
        debug_assert!(count <= self.window());
        let count = count.min(self.window());
        self.length += count;
    }

    /// Return the largest contiguous slice of allocated buffer elements starting
    /// at the given offset past the first allocated element, and up to the given size.
    #[must_use]
    pub fn get_allocated(&self, offset: usize, mut size: usize) -> &[T] {
        let start_at = self.get_idx(offset);
        // We can't read past the end of the allocated data.
        if offset > self.length {
            return &mut [];
        }
        // We can't read more than we have allocated.
        let clamped_length = self.length - offset;
        if size > clamped_length {
            size = clamped_length
        }
        // We can't contiguously dequeue past the end of the storage.
        let until_end = self.capacity() - start_at;
        if size > until_end {
            size = until_end
        }

        &self.storage[start_at..start_at + size]
    }

    /// Read as many elements from allocated buffer elements into the given slice
    /// starting at the given offset past the first allocated element, and return
    /// the amount read.
    #[must_use]
    pub fn read_allocated(&mut self, offset: usize, data: &mut [T]) -> usize
    where
        T: Copy,
    {
        let (size_1, offset, data) = {
            let slice = self.get_allocated(offset, data.len());
            data[..slice.len()].copy_from_slice(slice);
            (slice.len(), offset + slice.len(), &mut data[slice.len()..])
        };
        let size_2 = {
            let slice = self.get_allocated(offset, data.len());
            data[..slice.len()].copy_from_slice(slice);
            slice.len()
        };
        size_1 + size_2
    }

    /// Dequeue the given number of allocated buffer elements.
    ///
    /// # Panics
    /// Panics in debug builds if the number of elements given exceeds the number of
    /// allocated elements. Release builds dequeue only the allocated elements, for
    /// the same reason as [`Self::enqueue_unallocated`].
    pub fn dequeue_allocated(&mut self, count: usize) {
        debug_assert!(count <= self.len());
        let count = count.min(self.len());
        self.length -= count;
        self.read_at = self.get_idx(count);
    }
}

impl<T> From<Vec<T>> for RingBuffer<T> {
    fn from(storage: Vec<T>) -> RingBuffer<T> {
        RingBuffer::new(storage)
    }
}
