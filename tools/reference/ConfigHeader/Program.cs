using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore.Dns;

// The synthetic stream ends at or before the endpoint count. Never start a server.
var assembly = typeof(DnsServer).Assembly;
var digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
if (digest != args[0])
    throw new InvalidDataException("DnsServerCore assembly differs");
var read = typeof(DnsServer).GetMethod("ReadConfigFrom", BindingFlags.NonPublic | BindingFlags.Instance,
    [typeof(Stream), typeof(bool)]) ?? throw new MissingMethodException("ReadConfigFrom");
foreach (var line in File.ReadLines(args[1]))
{
    var fields = line.Split('\t');
    byte[] bytes = Convert.FromHexString(fields[1]);
    if (bytes.Length > 7)
        throw new InvalidDataException("only bounded header fixtures are permitted");
    using var stream = new MemoryStream(bytes, writable: false);
    var instance = RuntimeHelpers.GetUninitializedObject(typeof(DnsServer));
    GC.SuppressFinalize(instance);
    try
    {
        read.Invoke(instance, [stream, true]);
        throw new InvalidOperationException("incomplete body unexpectedly accepted");
    }
    catch (TargetInvocationException error) when (error.InnerException is InvalidDataException or EndOfStreamException)
    {
        if (!bytes.SequenceEqual(Convert.FromHexString(fields[1])))
            throw new InvalidOperationException("source changed");
        Console.WriteLine(JsonSerializer.Serialize(new {
            id = fields[0], consumed = stream.Position, exception = error.InnerException.GetType().Name,
            message = error.InnerException.Message
        }));
    }
}
