using System.Globalization;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using TechnitiumLibrary.Net.Dns;

// Validate every reference before invoking upstream code. stdout is outcomes only.
if (args.Length != 3) throw new ArgumentException("manifest input provenance");
using var manifest = JsonDocument.Parse(File.ReadAllText(args[0]));
var directory = Path.GetDirectoryName(Path.GetFullPath(args[0]))!;
foreach (var entry in manifest.RootElement.GetProperty("assemblies").EnumerateArray())
{
    var path = Path.GetFullPath(Path.Combine(directory, entry.GetProperty("path").GetString()!));
    var actual = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
    if (actual != entry.GetProperty("sha256").GetString())
        throw new InvalidDataException("assembly SHA-256 mismatch: " + Path.GetFileName(path));
}
CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
var expected = manifest.RootElement.GetProperty("assemblies").EnumerateArray()
    .ToDictionary(e => e.GetProperty("name").GetString()!, e => e.GetProperty("sha256").GetString()!);
// Load the server metadata and its five references without starting any service.
AssemblyLoadContext.Default.LoadFromAssemblyPath(Path.Combine(directory, "DnsServer/DnsServerCore/bin/Release/DnsServerCore.dll"));
var identities = new List<object>();
foreach (var name in expected.Keys)
{
    var assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(Path.Combine(directory, "TechnitiumLibrary/bin", name + ".dll"));
    var digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    if (digest != expected[name]) throw new InvalidDataException("loaded assembly SHA-256 mismatch: " + name);
    identities.Add(new { name, identity = assembly.FullName, path = assembly.Location, sha256 = digest });
}
// Check the assembly bound to the actual call site, independently of explicit loads.
var ttlAssembly = typeof(ZoneFile).Assembly;
var ttlHash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(ttlAssembly.Location)));
if (ttlHash != expected[ttlAssembly.GetName().Name!]) throw new InvalidDataException("TTL binding mismatch");
var rows = new List<object>();
foreach (var line in File.ReadLines(args[1]))
{
    using var doc = JsonDocument.Parse(line);
    var root = doc.RootElement;
    var id = root.GetProperty("id").GetString()!;
    var operation = root.GetProperty("operation").GetString();
    // Decode outside the exception boundary: malformed inputs are harness failures.
    var text = operation == "parse" ? root.GetProperty("input").GetString()! : null;
    var seconds = operation == "format" ? root.GetProperty("input").GetUInt32() : 0;
    if (operation != "parse" && operation != "format") throw new InvalidDataException("operation");
    try
    {
        rows.Add(operation == "parse"
            ? (object)new { id, seconds = ZoneFile.ParseTtl(text!) }
            : new { id, text = ZoneFile.GetTtlString(seconds) });
    }
    catch (FormatException) { rows.Add(new { id, error = "System.FormatException" }); }
    catch (OverflowException) { rows.Add(new { id, error = "System.OverflowException" }); }
}
File.WriteAllText(args[2], JsonSerializer.Serialize(new {
    process_id = Environment.ProcessId, culture = CultureInfo.CurrentCulture.Name,
    runtime = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    runner_checked = true, loaded = identities,
    all_loaded = AppDomain.CurrentDomain.GetAssemblies().Where(a => !a.IsDynamic).Select(a => new {
        identity = a.FullName, path = a.Location,
        sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(a.Location)))
    }).ToArray(),
    ttl_binding = new { path = ttlAssembly.Location, sha256 = ttlHash },
    identity_only_references = expected.Keys.Where(n => n != "TechnitiumLibrary.Net").ToArray(),
    note = "Five references explicitly loaded for identity verification; TTL may not use all of them. Server is never instantiated."
}, new JsonSerializerOptions { WriteIndented = true }));
foreach (var row in rows) Console.WriteLine(JsonSerializer.Serialize(row));
