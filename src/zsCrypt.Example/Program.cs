using zsCrypt.Types;
using System;

namespace zsCrypt.Example;

#region Subclass Definitions
/// <summary>
/// Encrypted player health — the Fody weaver injects a unique algorithm at compile time.
/// </summary>
internal class SecureHealth : EncryptedValue<int> {
    public SecureHealth() { }
    public SecureHealth(ref int value, bool eraseOrigin = false) : base(ref value, eraseOrigin) { }
    public static implicit operator SecureHealth(int value) => new(ref value);
}

/// <summary>
/// Encrypted player gold — receives a DIFFERENT algorithm than SecureHealth,
/// even though both wrap int.
/// </summary>
internal class SecureGold : EncryptedValue<int> {
    public SecureGold() { }
    public SecureGold(ref int value, bool eraseOrigin = false) : base(ref value, eraseOrigin) { }
    public static implicit operator SecureGold(int value) => new(ref value);
}

/// <summary>
/// Ephemeral API key — callback-only access with automatic cleanup.
/// The Fody weaver injects a unique algorithm at compile time.
/// </summary>
internal class SecureApiKey : EphemeralValue<string> {
    public SecureApiKey() { }
    public SecureApiKey(ref string value, bool eraseOrigin = true) : base(ref value, eraseOrigin) { }
    public static implicit operator SecureApiKey(string value) => new(ref value);
}
#endregion

/// <summary>
/// Demonstrates the core capabilities of zsCrypt.
/// Each type receives a unique encryption algorithm injected by the Fody weaver at build time.
/// </summary>
internal class Program {
    private static void Main() {
        Console.WriteLine("╔══════════════════════════════════════╗");
        Console.WriteLine("║          zsCrypt Demo                ║");
        Console.WriteLine("╚══════════════════════════════════════╝");
        Console.WriteLine();

        DemoEncryptedValue();
        DemoHiddenValue();
        DemoEphemeralValue();
        DemoCompileTimeEncryption();

        Console.WriteLine("Done.");
    }

    /// <summary>
    /// EncryptedValue — encrypts unmanaged value types in memory.
    /// Supports direct base-type usage and per-subclass unique algorithms.
    /// </summary>
    private static void DemoEncryptedValue() {
        Console.WriteLine("── EncryptedValue<T> ──────────────────");

        //Direct base-type usage
        int directVal = 42;
        using (EncryptedValue<int> direct = new(ref directVal)) {
            direct.Value += 8;
            Console.WriteLine($"  Direct:  42 + 8 = {direct.Value}");
        }

        //Subclassed — each type gets its own unique algorithm
        using (SecureHealth health = 100) {
            health.Value -= 25;
            int hp = health; //implicit conversion
            Console.WriteLine($"  Health:  100 - 25 = {hp}");
        }

        using (SecureGold gold = 5000) {
            gold.Value += 250;
            Console.WriteLine($"  Gold:    5000 + 250 = {gold.Value}");
        }

        Console.WriteLine();
    }

    /// <summary>
    /// HiddenValue — hides reference types behind encrypted GCHandle pointers.
    /// </summary>
    private static void DemoHiddenValue() {
        Console.WriteLine("── HiddenValue<T> ────────────────────");

        string secretStr = "SuperSecretPassword123";
        using (HiddenValue<string> secret = new(ref secretStr)) {
            Console.WriteLine($"  String:  {secret.Value}");
        }

        byte[] hiddenBytes = new byte[] { 0xCA, 0xFE };
        using (HiddenValue<byte[]> hidden = new(ref hiddenBytes)) {
            Console.WriteLine($"  Bytes:   [{string.Join(", ", hidden.Value)}]");
        }

        Console.WriteLine();
    }

    /// <summary>
    /// EphemeralValue — callback-only access, decrypted data destroyed immediately after use.
    /// </summary>
    private static void DemoEphemeralValue() {
        Console.WriteLine("── EphemeralValue<T> ──────────────────");

        //Origin erasure: the original string is zeroed after storage
        string apiKey = "sk-abc123def456ghi789";
        Console.WriteLine($"  Before:  \"{apiKey}\"");

        using (SecureApiKey secure = new(ref apiKey, eraseOrigin: true)) {
            Console.WriteLine($"  After:   \"{apiKey}\" (zeroed)");

            secure.Use((ref string decrypted) => Console.WriteLine($"  Callback: \"{decrypted}\""));

            int len = secure.Use((ref string d) => d.Length);
            Console.WriteLine($"  Length:  {len} (computed inside callback)");
        }

        Console.WriteLine();
    }

    /// <summary>
    /// Compile-time encryption — literal values are encrypted in the binary at build time.
    /// The plaintext never appears in the compiled assembly.
    /// </summary>
    private static void DemoCompileTimeEncryption() {
        Console.WriteLine("── Compile-Time Encryption ────────────");

        //Integer literal pre-encrypted at compile time
        int secretVal = 12345;
        using (EncryptedValue<int> secret = new(ref secretVal))
            Console.WriteLine($"  Int:     {secret.Value}");

        //Subclass with compile-time encrypted literal
        using (SecureHealth health = 9999)
            Console.WriteLine($"  Health:  {health.Value}");

        //String literal pre-encrypted — never appears as plaintext in the binary
        using (SecureApiKey key = "sk-live-7f3a9b2c4d5e6f")
            key.Use((ref string d) => Console.WriteLine($"  ApiKey:  {d}"));

        //Direct EphemeralValue with compile-time encrypted string
        EphemeralValue<string> msg = "Encrypted at compile time.";
        msg.Use((ref string d) => Console.WriteLine($"  String:  {d}"));
        msg.Dispose();

        EphemeralValue<string> msg2 = "Test Message 2.";
        msg2.Use((ref string d) => Console.WriteLine($"  String:  {d}"));
        msg2.Dispose();

        Console.WriteLine();
    }
}
