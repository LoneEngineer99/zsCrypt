using System;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace zsCrypt.Serialization;

/// <summary>
/// Provides fast serialization and deserialization of supported types to and from byte arrays.
/// Supports all unmanaged/blittable value types, strings, and byte arrays.
/// </summary>
public static class SerializationProvider {
    #region Methods - Type Support
    /// <summary>
    /// Determines whether the specified type is supported for serialization.
    /// </summary>
    /// <param name="type">The type to check.</param>
    /// <returns>True if the type can be serialized and deserialized.</returns>
    public static bool IsSupported(Type type) {
        //Strings are supported via UTF-8 encoding
        if (type == typeof(string))
            return true;

        //Byte arrays are supported directly via cloning
        if (type == typeof(byte[]))
            return true;

        //All unmanaged value types are supported via Marshal copy
        return type.IsValueType && IsUnmanaged(type);
    }
    #endregion

    #region Methods - Serialization
    /// <summary>
    /// Serializes a value of type T to a byte array.
    /// </summary>
    /// <typeparam name="T">The type to serialize.</typeparam>
    /// <param name="value">The value to serialize.</param>
    /// <returns>A new byte array containing the serialized value.</returns>
    public static byte[] Serialize<T>(T value) {
        //Get the runtime type
        Type type = typeof(T);

        //Handle strings via UTF-8
        if (type == typeof(string))
            return SerializeString((string)(object)value);

        //Handle byte arrays via clone
        if (type == typeof(byte[]))
            return CloneByteArray((byte[])(object)value);

        //Handle unmanaged value types via Marshal
        return type.IsValueType && IsUnmanaged(type)
            ? SerializeUnmanaged(value)
            : throw new NotSupportedException($"Type {type.FullName} is not supported for serialization.");
    }

    /// <summary>
    /// Deserializes a byte array back into a value of type T.
    /// </summary>
    /// <typeparam name="T">The type to deserialize into.</typeparam>
    /// <param name="data">The byte array containing serialized data.</param>
    /// <returns>The deserialized value of type T.</returns>
    public static T Deserialize<T>(byte[] data) {
        //Validate input
        if (data == null)
            throw new ArgumentNullException(nameof(data));

        //Get the runtime type
        Type type = typeof(T);

        //Handle strings via UTF-8
        if (type == typeof(string))
            return (T)(object)DeserializeString(data);

        //Handle byte arrays via clone
        if (type == typeof(byte[]))
            return (T)(object)CloneByteArray(data);

        //Handle unmanaged value types via Marshal
        return type.IsValueType && IsUnmanaged(type)
            ? DeserializeUnmanaged<T>(data)
            : throw new NotSupportedException($"Type {type.FullName} is not supported for deserialization.");
    }
    #endregion

    #region Methods - Unmanaged Types
    /// <summary>
    /// Serializes an unmanaged value type to bytes using Marshal memory copy.
    /// </summary>
    /// <typeparam name="T">The unmanaged value type.</typeparam>
    /// <param name="value">The value to serialize.</param>
    /// <returns>A byte array representation of the value.</returns>
    private static byte[] SerializeUnmanaged<T>(T value) {
        //Determine the size in bytes
        int size = Marshal.SizeOf<T>();
        byte[] bytes = new byte[size];

        //Allocate unmanaged memory and copy the struct into it
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try {
            Marshal.StructureToPtr(value, ptr, false);
            Marshal.Copy(ptr, bytes, 0, size);
        }
        finally {
            //Zero unmanaged memory to prevent plaintext leaking via the unmanaged heap
            ZeroUnmanagedMemory(ptr, size);
            Marshal.FreeHGlobal(ptr);
        }

        return bytes;
    }

    /// <summary>
    /// Deserializes bytes back into an unmanaged value type using Marshal memory copy.
    /// </summary>
    /// <typeparam name="T">The unmanaged value type.</typeparam>
    /// <param name="data">The byte array to deserialize.</param>
    /// <returns>The deserialized value.</returns>
    private static T DeserializeUnmanaged<T>(byte[] data) {
        //Determine the size and allocate unmanaged memory
        int size = Marshal.SizeOf<T>();
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try {
            //Copy bytes into unmanaged memory and read the struct
            Marshal.Copy(data, 0, ptr, Math.Min(size, data.Length));
            return Marshal.PtrToStructure<T>(ptr);
        }
        finally {
            //Zero unmanaged memory to prevent decrypted values leaking via the unmanaged heap
            ZeroUnmanagedMemory(ptr, size);
            Marshal.FreeHGlobal(ptr);
        }
    }
    #endregion

    #region Methods - Strings
    /// <summary>
    /// Serializes a string to a UTF-8 byte array.
    /// </summary>
    /// <param name="value">The string to serialize.</param>
    /// <returns>UTF-8 encoded bytes.</returns>
    private static byte[] SerializeString(string value) =>
        //Return empty for null/empty strings
        string.IsNullOrEmpty(value) ? (new byte[0]) : Encoding.UTF8.GetBytes(value);

    /// <summary>
    /// Deserializes a UTF-8 byte array back into a string.
    /// </summary>
    /// <param name="data">The UTF-8 encoded bytes.</param>
    /// <returns>The decoded string.</returns>
    private static string DeserializeString(byte[] data) =>
        //Return empty for null/empty arrays
        data == null || data.Length == 0 ? string.Empty : Encoding.UTF8.GetString(data);
    #endregion

    #region Methods - Byte Arrays
    /// <summary>
    /// Creates a defensive copy of a byte array.
    /// </summary>
    /// <param name="source">The byte array to clone.</param>
    /// <returns>A new byte array with the same contents.</returns>
    private static byte[] CloneByteArray(byte[] source) =>
        //Return empty for null/empty sources
        source == null || source.Length == 0 ? (new byte[0]) : (byte[])source.Clone();
    #endregion

    #region Methods - Memory Safety
    /// <summary>
    /// Zeros a region of unmanaged memory to prevent sensitive data from lingering after deallocation.
    /// Uses MethodImplOptions.NoInlining to prevent the JIT from optimizing away the zeroing.
    /// </summary>
    /// <param name="ptr">Pointer to the unmanaged memory region.</param>
    /// <param name="size">Number of bytes to zero.</param>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static unsafe void ZeroUnmanagedMemory(IntPtr ptr, int size) {
        //Zero each byte at the unmanaged address
        byte* p = (byte*)ptr;
        for (int i = 0; i < size; i++)
            p[i] = 0;
    }
    #endregion

    #region Methods - Helpers
    /// <summary>
    /// Determines if a type is unmanaged (contains no reference type fields at any nesting depth).
    /// Primitives, enums, and structs composed entirely of unmanaged fields qualify.
    /// </summary>
    /// <param name="type">The type to check.</param>
    /// <returns>True if the type is unmanaged.</returns>
    public static bool IsUnmanaged(Type type) {
        //Primitive types (int, float, bool, etc.) are always unmanaged
        if (type.IsPrimitive)
            return true;

        //Enums are backed by primitives
        if (type.IsEnum)
            return true;

        //Reference types are never unmanaged
        if (!type.IsValueType)
            return false;

        //Recursively check all instance fields of a struct
        foreach (FieldInfo field in type.GetFields(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public)) {
            //Any managed field makes this type managed
            if (!IsUnmanaged(field.FieldType))
                return false;
        }

        //All fields are unmanaged
        return true;
    }
    #endregion
}
