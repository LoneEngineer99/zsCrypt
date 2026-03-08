using System;
using System.Runtime.CompilerServices;
using zsCrypt.Memory;
using zsCrypt.Serialization;
using zsCrypt.Types;

namespace zsCrypt.Types;

/// <summary>
/// Encrypts an unmanaged value type in memory. The raw bytes are serialized,
/// encrypted via a virtual method, and stored internally. On access, the bytes
/// are cloned, decrypted, deserialized, and the decrypted clone is immediately
/// cleared from memory.
///
/// The Encrypt and Decrypt methods are virtual — the Fody weaver injects a unique
/// algorithm into this type and each subclass at compile time. Creating subclasses
/// is optional; using EncryptedValue directly is fully supported. Without the
/// weaver, values are stored unencrypted (development mode).
///
/// Supports implicit conversion to and from T for transparent usage.
/// Implements IDisposable to securely clear encrypted bytes on cleanup.
///
/// For reference types, use <see cref="HiddenValue{T}"/>.
/// For sensitive data with controlled decryption lifetime, use <see cref="EphemeralValue{T}"/>.
/// </summary>
/// <typeparam name="T">An unmanaged value type (int, float, double, structs with no reference fields, etc.).</typeparam>
public class EncryptedValue<T> : ISecureValue<T> where T : struct {
    #region Fields
    /// <summary>
    /// Encrypted byte representation of the stored value.
    /// </summary>
    private byte[] _encryptedBytes;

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
    /// <summary>
    /// Gets or sets the encrypted value. Reading decrypts and deserializes;
    /// writing serializes and encrypts.
    /// </summary>
    public T Value {
        get => Get();
        set => Set(ref value, false);
    }

    /// <inheritdoc />
    public bool IsDisposed => _disposed;
    #endregion

    #region Constructors
    /// <summary>
    /// Creates an empty encrypted value container. The value defaults to default(T).
    /// </summary>
    public EncryptedValue() { }

    /// <summary>
    /// Creates an encrypted value container initialized with the given value.
    /// Optionally erases the original value from caller memory after encryption.
    /// </summary>
    /// <param name="value">Reference to the value to encrypt and store.</param>
    /// <param name="eraseOrigin">When true, overwrites the caller's value with zeros after storing.</param>
    public EncryptedValue(ref T value, bool eraseOrigin = false) => Set(ref value, eraseOrigin);
    #endregion

    #region Methods - Get/Set
    /// <summary>
    /// Decrypts and returns the stored value. Clones the encrypted bytes first
    /// so the stored cipher text is never exposed, then clears the decrypted
    /// clone and the deserialized struct from the stack after use.
    /// Marked NoInlining to limit the lifetime of sensitive data on the stack.
    /// </summary>
    /// <returns>The decrypted value of type T.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private T Get() {
        //Ensure this instance is still usable
        ThrowIfDisposed();

        //Clone the encrypted bytes under lock
        byte[] bytes;
        lock (_lock) {
            //Re-check under lock — Dispose() may have run since ThrowIfDisposed()
            if (_disposed)
                throw new ObjectDisposedException(nameof(EncryptedValue<T>));

            //Return the default value if nothing has been stored
            if (_encryptedBytes == null || _encryptedBytes.Length == 0)
                return default;

            //Clone.
            bytes = (byte[])_encryptedBytes.Clone();
        }

        T result = default;
        try {
            //Decrypt the cloned bytes in-place
            Decrypt(bytes);

            //Deserialize into the value type
            result = SerializationProvider.Deserialize<T>(bytes);

            return result;
        }
        finally {
            //Clear the deserialized struct from the stack — the return value
            //has already been captured before this finally block executes
            MemoryCleaner.Destroy(ref result);

            //Clear the decrypted bytes from memory immediately, even on exception
            MemoryCleaner.Destroy(bytes);
        }
    }

    /// <summary>
    /// Serializes and encrypts the provided value, replacing any previously stored data.
    /// The old encrypted bytes are cleared before being replaced. The plaintext struct
    /// parameter is zeroed after serialization to prevent it from lingering on the stack.
    /// </summary>
    /// <param name="value">The value to encrypt and store.</param>
    /// <param name="eraseOrigin">When true, overwrites the caller's value with zeros after storing.</param>
    private void Set(ref T value, bool eraseOrigin) {
        //Ensure this instance is still usable
        ThrowIfDisposed();

        //Serialize the value to a byte array
        byte[] bytes = SerializationProvider.Serialize(value);

        //Optionally erase the caller's original value from memory immediately after serialization
        if (eraseOrigin)
            MemoryCleaner.Destroy(ref value);

        try {
            //Encrypt the bytes in-place
            Encrypt(bytes);
        }
        catch {
            //On failure, zero the plaintext bytes before propagating
            MemoryCleaner.Destroy(bytes);
            throw;
        }

        //Store the encrypted bytes under lock
        lock (_lock) {
            //Re-check under lock — Dispose() may have run since ThrowIfDisposed()
            if (_disposed) {
                MemoryCleaner.Destroy(bytes);
                throw new ObjectDisposedException(nameof(EncryptedValue<T>));
            }

            //Clear old encrypted bytes before replacing
            if (_encryptedBytes != null)
                MemoryCleaner.Destroy(_encryptedBytes);

            _encryptedBytes = bytes;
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
    /// Implicitly converts an EncryptedValue to its underlying value type by decrypting.
    /// </summary>
    /// <param name="encrypted">The encrypted value wrapper.</param>
    public static implicit operator T(EncryptedValue<T> encrypted) => encrypted == null ? default : encrypted.Value;

    /// <summary>
    /// Implicitly creates an EncryptedValue from a raw value. Note: this cannot erase
    /// the caller's original variable — use the ref constructor for that.
    /// </summary>
    /// <param name="value">The value to encrypt.</param>
    public static implicit operator EncryptedValue<T>(T value) => new(ref value);
    #endregion

    #region Methods - Overrides
    /// <summary>
    /// Returns the string representation of the decrypted value.
    /// The temporary decrypted struct is zeroed after use.
    /// </summary>
    /// <returns>The value's ToString() result.</returns>
    public override string ToString() {
        T temp = Value;
        try {
            return temp.ToString();
        }
        finally {
            MemoryCleaner.Destroy(ref temp);
        }
    }

    /// <summary>
    /// Compares by decrypted value. Supports comparison with both raw T values and other EncryptedValue instances.
    /// Temporary decrypted structs are zeroed after comparison.
    /// </summary>
    /// <param name="obj">The object to compare with.</param>
    /// <returns>True if the decrypted values are equal.</returns>
    public override bool Equals(object obj) {
        T temp = Value;
        try {
            //Handle direct value comparison
            if (obj is T directValue)
                return temp.Equals(directValue);

            //Handle EncryptedValue comparison
            if (obj is EncryptedValue<T> other) {
                T otherTemp = other.Value;
                try {
                    return temp.Equals(otherTemp);
                }
                finally {
                    MemoryCleaner.Destroy(ref otherTemp);
                }
            }

            return false;
        }
        finally {
            MemoryCleaner.Destroy(ref temp);
        }
    }

    /// <summary>
    /// Returns the hash code of the decrypted value.
    /// The temporary decrypted struct is zeroed after use.
    /// </summary>
    /// <returns>The hash code.</returns>
    public override int GetHashCode() {
        T temp = Value;
        try {
            return temp.GetHashCode();
        }
        finally {
            MemoryCleaner.Destroy(ref temp);
        }
    }
    #endregion

    #region IDisposable
    /// <summary>
    /// Throws ObjectDisposedException if this instance has been disposed.
    /// </summary>
    private void ThrowIfDisposed() {
        if (_disposed)
            throw new ObjectDisposedException(nameof(EncryptedValue<T>));
    }

    /// <summary>
    /// Securely clears the encrypted bytes from memory and marks this instance as disposed.
    /// </summary>
    public void Dispose() {
        if (_disposed)
            return;

        lock (_lock) {
            //Double-check under lock to handle concurrent Dispose calls
            if (_disposed)
                return;

            //Clear encrypted bytes from memory
            if (_encryptedBytes != null) {
                MemoryCleaner.Destroy(_encryptedBytes);
                _encryptedBytes = null;
            }

            _disposed = true;
        }
    }
    #endregion
}