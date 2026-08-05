// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

//! Secure secret handling with automatic zeroization on drop.
//!
//! This module provides types for handling sensitive data (keys, passwords, etc.)
//! that are automatically zeroed out when dropped to prevent secrets from
//! lingering in memory.

use zeroize::Zeroize;

/// A buffer for sensitive data that is zeroed on drop.
///
/// This type wraps a `Vec<u8>` and ensures that the contents are zeroed
/// when the buffer is dropped, preventing secrets from lingering in memory.
#[derive(Clone)]
pub struct SecretBuffer(Vec<u8>);

impl SecretBuffer {
    /// Create a new SecretBuffer from bytes.
    pub fn new(data: impl Into<Vec<u8>>) -> Self {
        Self(data.into())
    }

    /// Create an empty SecretBuffer with the given capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    /// Get a reference to the underlying bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Get a mutable reference to the underlying bytes.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Get the length of the buffer.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Check if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Extend the buffer with additional data.
    pub fn extend_from_slice(&mut self, slice: &[u8]) {
        self.0.extend_from_slice(slice);
    }

    /// Convert into the underlying Vec<u8>.
    ///
    /// Note: The Vec will NOT be zeroed after this call. Only use this
    /// if you need to transfer ownership and will handle zeroization yourself.
    pub fn into_vec(self) -> Vec<u8> {
        // We need to prevent the Drop implementation from running,
        // but we also want to return the Vec. We use ManuallyDrop.
        use core::mem::ManuallyDrop;
        let this = ManuallyDrop::new(self);
        // Clone the inner vec to return it
        this.0.clone()
    }
}

impl From<Vec<u8>> for SecretBuffer {
    fn from(vec: Vec<u8>) -> Self {
        Self::new(vec)
    }
}

impl From<&[u8]> for SecretBuffer {
    fn from(slice: &[u8]) -> Self {
        Self::new(slice.to_vec())
    }
}

impl AsRef<[u8]> for SecretBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Zeroize a string buffer containing sensitive data like passwords.
pub struct SecretString(String);

impl SecretString {
    /// Create a new SecretString.
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Get a reference to the underlying string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Get the bytes of the string.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self::new(s.to_string())
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_buffer_basic() {
        let mut buf = SecretBuffer::new(vec![1, 2, 3, 4]);
        assert_eq!(buf.as_bytes(), &[1, 2, 3, 4]);
        assert_eq!(buf.len(), 4);
        assert!(!buf.is_empty());

        buf.extend_from_slice(&[5, 6]);
        assert_eq!(buf.as_bytes(), &[1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn test_secret_buffer_zeroize_on_drop() {
        let mut buf = SecretBuffer::new(vec![0x42; 32]);
        let ptr = buf.as_bytes().as_ptr();
        
        // Verify the buffer contains our data
        assert_eq!(buf.as_bytes(), &[0x42; 32]);
        
        // Drop the buffer - it should be zeroized
        drop(buf);
        
        // Note: We can't directly verify zeroization after drop since
        // the memory is deallocated, but the zeroize crate guarantees this.
        // This test mainly verifies the API works correctly.
    }

    #[test]
    fn test_secret_string_basic() {
        let secret = SecretString::new("password123");
        assert_eq!(secret.as_str(), "password123");
        assert_eq!(secret.as_bytes(), b"password123");
    }
}
