// Copyright 2027  Pierre Krieger

//! Conversions between Vulkan handles and the objects of the library.
//!
//! Every handle, dispatchable or not, is the address of a boxed object of the library.

use alloc::boxed::Box;
use ash::vk::Handle;

/// Turns an object into a handle.
pub fn into_handle<T, H: Handle>(object: T) -> H {
    let address = Box::into_raw(Box::new(object)).expose_provenance();
    H::from_raw(crate::util::u64_from_usize(address))
}

/// Returns the object designated by a handle.
///
/// # Safety
///
/// The handle must have been returned by [`into_handle`] with the same `T`, and the object must
/// not be destroyed during the lifetime `'a`.
///
/// # Panic
///
/// Panics if the handle is null.
pub unsafe fn get<'a, T, H: Handle>(handle: H) -> &'a T {
    // SAFETY: guaranteed by the caller.
    let Some(object) = (unsafe { get_or_null(handle) }) else {
        panic!("null Vulkan handle")
    };
    object
}

/// Returns the object designated by a handle, or `None` if the handle is null.
///
/// # Safety
///
/// The handle must be null or have been returned by [`into_handle`] with the same `T`, and the
/// object must not be destroyed during the lifetime `'a`.
pub unsafe fn get_or_null<'a, T, H: Handle>(handle: H) -> Option<&'a T> {
    let address = crate::util::usize_from_u64(handle.as_raw())?;
    let pointer = core::ptr::with_exposed_provenance::<T>(address);
    // SAFETY: guaranteed by the caller.
    unsafe { pointer.as_ref() }
}

/// Destroys the object designated by a handle and returns it. Returns `None` if the handle is
/// null.
///
/// # Safety
///
/// The handle must be null or have been returned by [`into_handle`] with the same `T`, and must
/// not be used anymore afterwards.
pub unsafe fn take<T, H: Handle>(handle: H) -> Option<T> {
    let address = crate::util::usize_from_u64(handle.as_raw())?;
    let pointer = core::ptr::with_exposed_provenance_mut::<T>(address);
    if pointer.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller.
    Some(*unsafe { Box::from_raw(pointer) })
}
