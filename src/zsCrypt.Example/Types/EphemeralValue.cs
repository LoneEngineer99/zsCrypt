using System;
using zsCrypt.Memory;
using zsCrypt.Serialization;

namespace zsCrypt.Types;

/// <summary>
/// Delegate for <see cref="EphemeralValue{T}.Use(RefAction{T})"/> callbacks that receive
/// the decrypted value by reference. Passing by reference prevents an automatic stack copy
/// of value types, ensuring that <see cref="MemoryCleaner"/> can fully zero the single
/// location after the callback returns.
/// </summary>
/// <typeparam name="T">The type of the decrypted value.</typeparam>
/// <param name="value">Reference to the decrypted value. Do not copy or capture this reference.</param>
public delegate void RefAction<T>(ref T value);

/// <summary>
/// Delegate for <see cref="EphemeralValue{T}.Use{TResult}(RefFunc{T, TResult})"/> callbacks
/// that receive the decrypted value by reference and return a computed result.
/// </summary>
/// <typeparam name="T">The type of the decrypted value.</typeparam>
/// <typeparam name="TResult">The type of the computed result.</typeparam>
/// <param name="value">Reference to the decrypted value. Do not copy or capture this reference.</param>
/// <returns>A result derived from the decrypted value.</returns>
public delegate TResult RefFunc<T, TResult>(ref T value);

/// <summary>
/// Encrypts sensitive data in memory and strictly controls the lifetime of decrypted values.
/// The decrypted value is only accessible inside a callback and is destroyed immediately after
/// the callback completes — the decrypted form never escapes into caller-controlled memory.
/// **UNLESS** the caller performs operations inside the callback that allocate a new independent copy of the value. 
///
/// The Encrypt and Decrypt methods are virtual — the Fody weaver injects a unique
/// algorithm into this type and each subclass at compile time. Creating subclasses
/// is optional; using EphemeralValue&lt;T&gt; directly is fully supported. Without the
/// weaver, values are stored unencrypted (development mode).
///
/// Use the explicit constructor with ref to erase the original value from caller memory.
/// The implicit operator creates a convenient shorthand but cannot erase the caller's variable.
///
/// <b>CRITICAL:</b> Inside the <c>Use</c> callback, do NOT perform operations that
/// allocate a new independent copy of the decrypted value. The decrypted value is passed
/// by reference to prevent automatic stack copies of value types from leaking unzeroed
/// memory. For reference types such as <c>string</c> and <c>byte[]</c>,
/// <see cref="MemoryCleaner"/> zeroes the object's backing memory in-place, so simply
/// holding another reference to the same object is safe — both variables point to the same
/// memory that will be zeroed. However, any operation that allocates a NEW object
/// (e.g. string concatenation, <c>string.Copy</c>, <c>Substring</c>, <c>ToUpper</c>,
/// string interpolation, <c>Array.Clone</c>) produces an untracked copy that will NOT be
/// zeroed and will remain in memory after the callback returns, defeating the security
/// lifecycle control. For value types, any explicit assignment (e.g. <c>int x = value;</c>)
/// copies the value itself and leaves the copy unzeroed.
///
/// For simple value types, use <see cref="EncryptedValue{T}"/>.
/// For reference types that need persistent access, use <see cref="HiddenValue{T}"/>.
/// </summary>
/// <typeparam name="T">The type of value to protect. Must be supported by SerializationProvider and MemoryCleaner.</typeparam>
public class EphemeralValue<T> : ISecureValue {
    #region Fields
    /// <summary>
    /// Encrypted backing bytes stored behind a HiddenValue for pointer obscuring.
    /// </summary>
    private HiddenValue<byte[]> _encryptedBytes;

    /// <summary>
    /// Lock for thread-safe access to the encrypted data.
    /// </summary>
    private readonly object _lock = new();

    /// <summary>
    /// Tracks whether this instance has been disposed.
    /// Volatile ensures all threads see the latest value without requiring a lock.
    /// </summary>
    private volatile bool _disposed;
    #endregion

    #region Properties
    /// <inheritdoc />
    public bool IsDisposed => _disposed;
    #endregion

    #region Constructors
    /// <summary>
    /// Creates an empty ephemeral value container.
    /// </summary>
    public EphemeralValue() {
        //Validate the type is supported before allowing construction
        ValidateType();

        byte[] empty = new byte[0];
        _encryptedBytes = new HiddenValue<byte[]>(ref empty);
    }

    /// <summary>
    /// Creates an ephemeral value container initialized with the given value.
    /// Optionally erases the original value from caller memory.
    /// </summary>
    /// <param name="value">Reference to the value to encrypt and store.</param>
    /// <param name="eraseOrigin">When true, overwrites the caller's value with zeros after storing.</param>
    public EphemeralValue(ref T value, bool eraseOrigin = true) {
        //Validate the type is supported
        ValidateType();

        //Encrypt and store the value
        Set(ref value, eraseOrigin);
    }
    #endregion

    #region Methods - Validation
    /// <summary>
    /// Validates that T is supported for both serialization and memory cleaning.
    /// Throws NotSupportedException if the type cannot be safely handled.
    /// </summary>
    private void ValidateType() {
        //Check serialization support
        if (!SerializationProvider.IsSupported(typeof(T)))
            throw new NotSupportedException();

        //Check memory cleaning support
        if (!MemoryCleaner.IsSupported(typeof(T)))
            throw new NotSupportedException();
    }
    #endregion

    #region Methods - Set
    /// <summary>
    /// Serializes, encrypts, and stores the value. Optionally erases the original from caller memory.
    /// </summary>
    /// <param name="value">Reference to the value to store.</param>
    /// <param name="eraseOrigin">When true, overwrites the original value with zeros.</param>
    private void Set(ref T value, bool eraseOrigin) {
        //Serialize the value to bytes
        byte[] bytes = SerializationProvider.Serialize(value);

        try {
            //Encrypt the bytes in-place
            Encrypt(bytes);
        }
        catch {
            //On failure, zero the plaintext bytes before propagating
            MemoryCleaner.Destroy(bytes);
            throw;
        }

        //Store behind a HiddenValue for additional pointer obscuring
        lock (_lock) {
            //Re-check under lock — Dispose() may have run since ThrowIfDisposed()
            if (_disposed) {
                MemoryCleaner.Destroy(bytes);
                throw new ObjectDisposedException(nameof(EphemeralValue<T>));
            }

            //Dispose previous backing store if present
            _encryptedBytes?.Dispose();
            _encryptedBytes = new HiddenValue<byte[]>(ref bytes);
        }

        //Erase the original value from caller memory if requested
        if (eraseOrigin)
            MemoryCleaner.Destroy(ref value);
    }
    #endregion

    #region Methods - Get
    /// <summary>
    /// Provides controlled access to the decrypted value through a callback.
    /// The decrypted value is passed by reference to prevent automatic stack copies
    /// of value types from leaking unzeroed memory. The decrypted value and its
    /// intermediate byte arrays are destroyed immediately after the callback completes,
    /// even if an exception occurs.
    /// </summary>
    /// <param name="callback">
    /// Action to perform with the decrypted value.
    /// <b>CRITICAL:</b> Do NOT perform operations inside this callback that allocate a new
    /// independent copy of the value. For reference types (<c>string</c>, <c>byte[]</c>),
    /// <see cref="MemoryCleaner"/> zeroes the object's backing memory in-place, so holding
    /// another reference to the <em>same</em> object is safe. What is unsafe is any operation
    /// that creates a <em>new</em> object: string concatenation, <c>string.Copy</c>,
    /// <c>Substring</c>, <c>ToUpper</c>, string interpolation, <c>Array.Clone</c>, etc.
    /// Such allocations produce an untracked object that will NOT be zeroed after the callback
    /// returns, defeating the security lifecycle control. For value types, any explicit
    /// assignment (e.g. <c>int x = value;</c>) copies the value and leaves the copy unzeroed.
    /// </param>
    public void Use(RefAction<T> callback) {
        //Validate state and input
        ThrowIfDisposed();
        if (callback == null)
            throw new ArgumentNullException(nameof(callback));

        //Clone the encrypted bytes under lock
        byte[] bytes = null;
        lock (_lock) {
            //Re-check under lock — Dispose() may have run since ThrowIfDisposed()
            if (_disposed)
                throw new ObjectDisposedException(nameof(EphemeralValue<T>));

            byte[] stored = _encryptedBytes?.Value;
            if (stored != null && stored.Length > 0)
                bytes = (byte[])stored.Clone();

            //Null the local reference to avoid holding it beyond the lock
            stored = null;
        }

        //If nothing is stored, invoke callback with default outside the lock to avoid deadlock
        if (bytes == null) {
            T def = default;
            callback(ref def);
            return;
        }

        try {
            //Decrypt the cloned bytes inside try to ensure cleanup on any interruption
            Decrypt(bytes);

            //Deserialize into the target type
            T deserialized = SerializationProvider.Deserialize<T>(bytes);

            try {
                //Execute the caller's callback with ref to avoid stack copies
                callback(ref deserialized);
            }
            finally {
                //Destroy the deserialized value immediately
                MemoryCleaner.Destroy(ref deserialized);
            }
        }
        finally {
            //Destroy the decrypted byte array
            MemoryCleaner.Destroy(bytes);
        }
    }

    /// <summary>
    /// Provides controlled access to the decrypted value through a callback that returns a result.
    /// The decrypted value is passed by reference to prevent automatic stack copies
    /// of value types from leaking unzeroed memory. The decrypted value and its
    /// intermediate byte arrays are destroyed immediately after the callback completes,
    /// even if an exception occurs.
    /// </summary>
    /// <typeparam name="TResult">The return type of the callback.</typeparam>
    /// <param name="callback">
    /// Function to perform with the decrypted value.
    /// <b>CRITICAL:</b> Do NOT perform operations inside this callback that allocate a new
    /// independent copy of the value. For reference types (<c>string</c>, <c>byte[]</c>),
    /// <see cref="MemoryCleaner"/> zeroes the object's backing memory in-place, so holding
    /// another reference to the <em>same</em> object is safe. What is unsafe is any operation
    /// that creates a <em>new</em> object: string concatenation, <c>string.Copy</c>,
    /// <c>Substring</c>, <c>ToUpper</c>, string interpolation, <c>Array.Clone</c>, etc.
    /// Such allocations produce an untracked object that will NOT be zeroed after the callback
    /// returns, defeating the security lifecycle control. For value types, any explicit
    /// assignment (e.g. <c>int x = value;</c>) copies the value and leaves the copy unzeroed.
    /// The return value should be a computed result derived from the protected data (e.g. a
    /// length or hash), not the protected data itself or a new allocation of it.
    /// </param>
    /// <returns>The result returned by the callback.</returns>
    public TResult Use<TResult>(RefFunc<T, TResult> callback) {
        //Validate state and input
        ThrowIfDisposed();
        if (callback == null)
            throw new ArgumentNullException(nameof(callback));

        //Clone the encrypted bytes under lock
        byte[] bytes = null;
        lock (_lock) {
            //Re-check under lock — Dispose() may have run since ThrowIfDisposed()
            if (_disposed)
                throw new ObjectDisposedException(nameof(EphemeralValue<T>));

            byte[] stored = _encryptedBytes?.Value;
            if (stored != null && stored.Length > 0)
                bytes = (byte[])stored.Clone();

            //Null the local reference to avoid holding it beyond the lock
            stored = null;
        }

        //If nothing is stored, invoke callback with default outside the lock to avoid deadlock
        if (bytes == null) {
            T def = default;
            return callback(ref def);
        }

        try {
            //Decrypt the cloned bytes inside try to ensure cleanup on any interruption
            Decrypt(bytes);

            //Deserialize into the target type
            T deserialized = SerializationProvider.Deserialize<T>(bytes);

            try {
                //Execute the caller's callback with ref to avoid stack copies
                return callback(ref deserialized);
            }
            finally {
                //Destroy the deserialized value immediately
                MemoryCleaner.Destroy(ref deserialized);
            }
        }
        finally {
            //Destroy the decrypted byte array
            MemoryCleaner.Destroy(bytes);
        }
    }
    #endregion

    #region Methods - Encrypt/Decrypt
    /// <summary>
    /// Encrypts data in-place. The Fody weaver injects a unique algorithm into this type
    /// and each subclass at compile time. Override in subclasses for custom logic.
    /// </summary>
    /// <param name="data">The byte array to encrypt in-place.</param>
    protected virtual void Encrypt(byte[] data) { }

    /// <summary>
    /// Decrypts data in-place. The Fody weaver injects a unique algorithm into this type
    /// and each subclass at compile time. Override in subclasses for custom logic.
    /// </summary>
    /// <param name="data">The byte array to decrypt in-place.</param>
    protected virtual void Decrypt(byte[] data) { }
    #endregion

    #region Methods - Operators
    /// <summary>
    /// Implicitly creates an EphemeralValue from a raw value. Note: this cannot erase
    /// the caller's original variable — use the ref constructor for that.
    /// </summary>
    /// <param name="value">The value to encrypt.</param>
    public static implicit operator EphemeralValue<T>(T value) => new(ref value);
    #endregion

    #region IDisposable
    /// <summary>
    /// Throws ObjectDisposedException if this instance has been disposed.
    /// </summary>
    private void ThrowIfDisposed() {
        if (_disposed)
            throw new ObjectDisposedException(nameof(EphemeralValue<T>));
    }

    /// <summary>
    /// Disposes the ephemeral value, clearing all encrypted data and the hidden backing store from memory.
    /// </summary>
    public void Dispose() {
        if (_disposed)
            return;

        lock (_lock) {
            //Double-check under lock to handle concurrent Dispose calls
            if (_disposed)
                return;

            //Dispose the hidden value backing store
            _encryptedBytes?.Dispose();
            _encryptedBytes = null;

            _disposed = true;
        }
    }
    #endregion
}