using System;

namespace zsCrypt.Types;

/// <summary>
/// Common interface for all secure value types in zsCrypt.
/// Provides a uniform contract for lifecycle management of protected data.
/// All implementations guarantee secure memory cleanup on disposal.
/// </summary>
public interface ISecureValue : IDisposable {
    /// <summary>
    /// Indicates whether this instance has been disposed and its protected data cleared from memory.
    /// </summary>
    bool IsDisposed { get; }
}

/// <summary>
/// Interface for secure value types that provide direct access to the protected value.
/// Implemented by <see cref="EncryptedValue{T}"/> (value types) and <see cref="HiddenValue{T}"/> (reference types).
///
/// <see cref="EphemeralValue{T}"/> intentionally does NOT implement this interface because it
/// restricts access to callback-only patterns via <c>Use()</c> — the decrypted value never
/// escapes into caller-controlled memory.
/// </summary>
/// <typeparam name="T">The type of the protected value.</typeparam>
public interface ISecureValue<T> : ISecureValue {
    /// <summary>
    /// Gets or sets the protected value. Reading decrypts; writing encrypts.
    /// </summary>
    T Value { get; set; }
}
