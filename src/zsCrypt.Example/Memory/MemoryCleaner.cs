using System;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace zsCrypt.Memory;

/// <summary>
/// Provides secure memory clearing operations for sensitive data.
/// Overwrites values in-place to prevent residual data from being recovered via memory scanning.
/// Supports primitives, structs, strings, and byte arrays.
///
/// All clearing methods use [MethodImpl(MethodImplOptions.NoInlining)] to prevent the JIT
/// from optimizing away dead stores to sensitive data.
/// </summary>
public static class MemoryCleaner {
    #region Methods - Generic Destroy
    /// <summary>
    /// Destroys a single value by overwriting it in memory. For strings, the character buffer
    /// is zeroed in-place. For value types, the value is set to default.
    /// Marked NoInlining to prevent the JIT from eliminating the zeroing as a dead store.
    /// </summary>
    /// <typeparam name="T">The type of value to destroy.</typeparam>
    /// <param name="value">Reference to the value to destroy.</param>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Destroy<T>(ref T value) {
        //Get the runtime type
        Type type = typeof(T);

        //Skip unsupported types silently
        if (type.IsEnum || type.IsInterface)
            return;

        //Null reference check for classes
        if (type.IsClass && value == null)
            return;

        //Handle strings with secure character-level overwrite
        if (type == typeof(string)) {
            DestroyString((string)(object)value);
            value = default;
            return;
        }

        //Handle byte arrays with zeroing
        if (type == typeof(byte[])) {
            ZeroByteArray((byte[])(object)value);
            value = default;
            return;
        }

        //For value types, set to default (zeros the memory)
        if (type.IsValueType) {
            value = default;
            return;
        }
    }
    #endregion

    #region Methods - Array Destroy
    /// <summary>
    /// Destroys an array by zeroing all elements. Thread-safe via lock on the array instance.
    /// Marked NoInlining to prevent the JIT from eliminating the zeroing as a dead store.
    /// </summary>
    /// <typeparam name="T">The element type of the array.</typeparam>
    /// <param name="array">The array to destroy.</param>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Destroy<T>(T[] array) {
        //Validate
        if (array == null || array.Length == 0)
            return;

        //Zero each element under lock for thread safety
        lock (array) {
            for (int i = 0; i < array.Length; i++)
                array[i] = default;
        }
    }
    #endregion

    #region Methods - Specialized Destroy
    /// <summary>
    /// Securely overwrites the contents of a string in memory using pinned pointer access.
    /// This bypasses string immutability to zero all characters in-place.
    /// Marked NoInlining to prevent the JIT from eliminating the zeroing as a dead store.
    /// </summary>
    /// <param name="value">The string whose characters will be overwritten with null bytes.</param>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static unsafe void DestroyString(string value) {
        //Validate
        if (string.IsNullOrEmpty(value))
            return;

        //Pin the string and overwrite each character with null
        fixed (char* ptr = value) {
            for (int i = 0; i < value.Length; i++)
                ptr[i] = '\0';
        }
    }

    /// <summary>
    /// Securely overwrites a byte array with zeros using CryptographicOperations.ZeroMemory,
    /// which is guaranteed not to be optimized away by the JIT.
    /// </summary>
    /// <param name="array">The byte array to zero.</param>
    private static void ZeroByteArray(byte[] array) {
        //Validate
        if (array == null || array.Length == 0)
            return;

        //Use CryptographicOperations.ZeroMemory which resists JIT dead-store elimination
        CryptographicOperations.ZeroMemory(array);
    }
    #endregion

    #region Methods - Support Check
    /// <summary>
    /// Determines whether a type is supported for memory cleaning.
    /// </summary>
    /// <param name="type">The type to check.</param>
    /// <returns>True if the type can be securely cleared from memory.</returns>
    public static bool IsSupported(Type type) {
        //Strings are supported (character-level overwrite)
        if (type == typeof(string))
            return true;

        //Byte arrays are supported (Array.Clear)
        if (type == typeof(byte[]))
            return true;

        //All value types are supported (set to default)
        return type.IsValueType;
    }
    #endregion
}
