using System;
using System.Runtime.InteropServices;
using zsCrypt.Memory;

namespace zsCrypt.Types;

/// <summary>
/// Obscures a reference type in memory by storing it behind a GCHandle whose
/// IntPtr pointer value is encrypted via an internal <see cref="EncryptedValue{T}"/>.
/// Memory scanners following pointer chains will not find the target object
/// because the handle value is encrypted by the EncryptedValue's algorithm.
///
/// Unlike EncryptedValue and EphemeralValue, HiddenValue does not have its own
/// Encrypt/Decrypt — it delegates encryption entirely to the internal
/// EncryptedValue&lt;long&gt;. The Fody weaver injects a unique algorithm
/// into that EncryptedValue subclass at compile time.
///
/// Supports implicit conversion to and from T for transparent usage.
/// Implements IDisposable to free the GCHandle and clear encrypted data on cleanup.
/// Includes a finalizer as a safety net for handle deallocation.
///
/// For value types, use <see cref="EncryptedValue{T}"/>.
/// For sensitive data with controlled decryption lifetime, use <see cref="EphemeralValue{T}"/>.
/// </summary>
/// <typeparam name="T">A reference type to hide in memory.</typeparam>
public class HiddenValue<T> : ISecureValue<T> where T : class {
    #region Fields
    /// <summary>
    /// The GCHandle's IntPtr value stored as an encrypted long.
    /// Using long ensures consistent size across 32-bit and 64-bit platforms.
    /// </summary>
    private EncryptedValue<long> _handleValue;

    /// <summary>
    /// Lock for thread-safe access to the handle.
    /// </summary>
    private readonly object _lock = new();

    /// <summary>
    /// Tracks whether this instance has been disposed.
    /// Volatile ensures all threads see the latest value without requiring a lock.
    /// </summary>
    private volatile bool _disposed;

    /// <summary>
    /// Tracks whether a GCHandle is currently allocated to avoid invalid free attempts.
    /// Volatile ensures the finalizer thread always sees the latest state.
    /// </summary>
    private volatile bool _hasHandle;
    #endregion

    #region Properties
    /// <summary>
    /// Gets or sets the hidden value. Reading decrypts the handle and accesses its target;
    /// writing allocates a new GCHandle and encrypts its pointer.
    /// </summary>
    public T Value {
        get => Get();
        set => Set(value);
    }

    /// <inheritdoc />
    public bool IsDisposed => _disposed;
    #endregion

    #region Constructors
    /// <summary>
    /// Creates an empty hidden value container.
    /// </summary>
    public HiddenValue() => _handleValue = new EncryptedValue<long>();

    /// <summary>
    /// Creates a hidden value container initialized with the given reference.
    /// Optionally erases the original reference from caller memory after storing.
    /// </summary>
    /// <param name="value">Reference to the value to hide in memory.</param>
    /// <param name="eraseOrigin">When true, overwrites the caller's reference with null/default after storing.</param>
    public HiddenValue(ref T value, bool eraseOrigin = false) {
        _handleValue = new EncryptedValue<long>();
        Set(value);

        //Erase the original value from caller memory if requested.
        //This must be done here (not inside Set) because Set receives the
        //reference by value and cannot propagate ref back to the caller.
        if (eraseOrigin)
            MemoryCleaner.Destroy(ref value);
    }
    #endregion

    #region Methods - Get/Set
    /// <summary>
    /// Retrieves the hidden object by decrypting the GCHandle pointer and accessing its target.
    /// The decrypted handle value is zeroed from the stack after use.
    /// </summary>
    /// <returns>The hidden object, or default(T) if nothing is stored.</returns>
    private T Get() {
        //Ensure this instance is still usable
        ThrowIfDisposed();

        lock (_lock) {
            //Re-check under lock — Dispose() may have run since ThrowIfDisposed()
            if (_disposed)
                throw new ObjectDisposedException(nameof(HiddenValue<T>));

            //Return default if no handle is allocated
            if (!_hasHandle)
                return default;

            //Decrypt the handle pointer and reconstruct the GCHandle
            long handleValue = _handleValue.Value;
            try {
                GCHandle handle = GCHandle.FromIntPtr(new IntPtr(handleValue));

                //Return the target object
                return (T)handle.Target;
            }
            finally {
                //Zero the decrypted pointer from the stack via NoInlining method.
                //This is purely optional since the function scope will end immediately after and removed from the stack.
                MemoryCleaner.Destroy(ref handleValue);
            }
        }
    }

    /// <summary>
    /// Hides a reference by allocating a GCHandle and encrypting its IntPtr value.
    /// Frees any previously allocated handle first.
    /// </summary>
    /// <param name="value">The reference to hide. Null clears the stored value.</param>
    private void Set(T value) {
        //Ensure this instance is still usable
        ThrowIfDisposed();

        lock (_lock) {
            //Re-check under lock — Dispose() may have run since ThrowIfDisposed()
            if (_disposed)
                throw new ObjectDisposedException(nameof(HiddenValue<T>));

            //Free the previous handle if one exists
            FreeHandle();

            //Handle null assignment by clearing state
            if (value == null) {
                _hasHandle = false;
                return;
            }

            //Allocate a GCHandle to keep the reference alive and prevent GC collection
            GCHandle handle = GCHandle.Alloc(value);

            //Encrypt and store the handle's IntPtr value as a long
            _handleValue.Value = GCHandle.ToIntPtr(handle).ToInt64();
            _hasHandle = true;
        }
    }
    #endregion

    #region Methods - Handle Management
    /// <summary>
    /// Frees the currently allocated GCHandle if one exists. Safe to call multiple times.
    /// The decrypted handle pointer is zeroed from the stack after use.
    /// </summary>
    private void FreeHandle() {
        //Skip if no handle is currently allocated
        if (!_hasHandle)
            return;

        //Decrypt the handle value and free the GCHandle
        long handleValue = _handleValue.Value;
        try {
            if (handleValue != 0) {
                GCHandle handle = GCHandle.FromIntPtr(new IntPtr(handleValue));
                if (handle.IsAllocated)
                    handle.Free();
            }
        }
        finally {
            //Zero the decrypted pointer from the stack via NoInlining method
            //This is purely optional since the function scope will end immediately after and removed from the stack.
            MemoryCleaner.Destroy(ref handleValue);
        }

        _hasHandle = false;
    }
    #endregion

    #region Methods - Operators
    /// <summary>
    /// Implicitly converts a HiddenValue to its underlying reference type by decrypting the handle.
    /// </summary>
    /// <param name="hidden">The hidden value wrapper.</param>
    public static implicit operator T(HiddenValue<T> hidden) => hidden == null ? default : hidden.Value;

    /// <summary>
    /// Implicitly creates a HiddenValue from a raw reference. Note: this cannot erase
    /// the caller's original variable — use the ref constructor for that.
    /// </summary>
    /// <param name="value">The reference to hide.</param>
    public static implicit operator HiddenValue<T>(T value) => new(ref value);
    #endregion

    #region Methods - Overrides
    /// <summary>
    /// Returns the string representation of the hidden value.
    /// </summary>
    /// <returns>The value's ToString() result, or empty string if null.</returns>
    public override string ToString() {
        T val = Value;
        return val?.ToString() ?? string.Empty;
    }
    #endregion

    #region IDisposable
    /// <summary>
    /// Throws ObjectDisposedException if this instance has been disposed.
    /// </summary>
    private void ThrowIfDisposed() {
        if (_disposed)
            throw new ObjectDisposedException(nameof(HiddenValue<T>));
    }

    /// <summary>
    /// Frees the GCHandle and clears all encrypted data from memory.
    /// </summary>
    public void Dispose() {
        if (_disposed)
            return;

        lock (_lock) {
            //Double-check under lock to handle concurrent Dispose calls
            if (_disposed)
                return;

            //Free the GC handle pointing to the hidden object
            FreeHandle();

            //Dispose the encrypted handle storage
            _handleValue?.Dispose();
            _handleValue = null;

            _disposed = true;
        }

        //Suppress finalizer since we've already cleaned up
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Finalizer safety net to ensure the GCHandle is freed if Dispose is not called.
    /// </summary>
    ~HiddenValue() {
        try {
            FreeHandle();
        }
        catch {
            //Suppress exceptions in the finalizer
        }
    }
    #endregion
}
