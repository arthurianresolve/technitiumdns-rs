using System.Globalization;
using System.Net;
using System.Net.Mail;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using AdvancedBlocking;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length is not (6 or 7 or 8 or 9) || new FileInfo("/proc/self/ns/net").LinkTarget == args[1])
    throw new ArgumentException("Supply a scratch folder and run in a fresh network namespace");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from list probe")
    : null;
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
var hashes = manifest.RootElement.GetProperty("build_sha256");
var assemblies = new[] {
    AssemblyIdentity(typeof(DnsServer).Assembly, hashes.GetProperty("DnsServerCore").GetString()!),
    AssemblyIdentity(typeof(DnsDatagram).Assembly, hashes.GetProperty("TechnitiumLibrary.Net").GetString()!),
    AssemblyIdentity(typeof(App).Assembly, args[4]),
    AssemblyIdentity(typeof(IDnsServer).Assembly, args[5])
};
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies
}));

string scratch = args[0];
if (args.Length == 7 && args[6] == "core-wire")
{
    await CoreWire.RunAsync(scratch, args[3]);
    RejectExcludedAssembly();
    return;
}
if (args.Length == 7 && args[6] == "advanced-select")
{
    await AdvancedSelector.RunAsync(scratch, args[3]);
    RejectExcludedAssembly();
    return;
}
if (args.Length == 7 && args[6] == "advanced-wire")
{
    await AdvancedWire.RunAsync(scratch, args[3]);
    RejectExcludedAssembly();
    return;
}
if (args.Length is 8 or 9)
{
    if (args.Length == 9 && args[8] != "check-time")
        throw new ArgumentException("Unknown refresh observation mode");
    await RefreshCases.RunAsync(scratch, args[6], args[7], args[3], args.Length == 9);
    RejectExcludedAssembly();
    return;
}
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var input = inputs.RootElement;
string caseId = input.GetProperty("case").GetString()!;
var queries = input.GetProperty("queries").EnumerateArray().Select(q => q.GetString()!).ToArray();
await using var log = new LogManager(true, scratch);
await using var server = new DnsServer(scratch, scratch, new IPEndPoint(IPAddress.Loopback, 54054), log, "fixture.example");
var core = server.BlockListZoneManager;
core.BlockListUpdateIntervalHours = 0;
var appServer = DispatchProxy.Create<IDnsServer, ListServer>();
((ListServer)(object)appServer).Folder = scratch;

foreach (var variant in input.GetProperty("variants").EnumerateObject())
{
    string path = Path.Combine(scratch, variant.Name + ".txt");
    File.WriteAllText(path, variant.Value.GetString()!);
    var uri = new Uri(path);
    object?[] coreArgs = [uri, false, null];
    var coreBlocked = (Queue<string>)Call(core, "ReadListFile", coreArgs)!;
    var coreAllowed = (Queue<string>)coreArgs[2]!;
    core.BlockListUrls = [uri.AbsoluteUri];
    Call(core, "LoadBlockLists", []);
    var plain = AppList("BlockList", appServer, uri, path, false);
    var plainBlocked = (Queue<string>)Call(plain, "ReadListFile", [])!;
    var adblock = AppList("AdBlockList", appServer, uri, path);
    object?[] adblockArgs = [null, null];
    Call(adblock, "ReadAdblockListFile", adblockArgs);
    Call(plain, "LoadListZone", []);
    Call(adblock, "LoadListZone", []);

    var observations = queries.Select(name => {
        var question = new[] { new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN) };
        var request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false,
            true, false, false, false, DnsResponseCode.NoError, question);
        return new {
            name,
            core_allowed = core.IsAllowed(request),
            core_blocked = core.Query(request) is not null,
            plain_blocked = Match(plain, "IsZoneFound", name),
            adblock_allowed = Match(adblock, "IsZoneAllowed", name),
            adblock_blocked = Match(adblock, "IsZoneBlocked", name)
        };
    }).ToArray();
    Console.WriteLine(JsonSerializer.Serialize(new {
        case_id = caseId, variant = variant.Name, feed_sha256 = Digest(path),
        core = new { allowed = coreAllowed, blocked = coreBlocked },
        advanced_plain = new { blocked = plainBlocked },
        advanced_adblock = new { allowed = adblockArgs[0], blocked = adblockArgs[1] },
        observations
    }));
}
RejectExcludedAssembly();

static void RejectExcludedAssembly()
{
    if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
        throw new InvalidOperationException("Advisory dependency loaded");
}

static object AppList(string name, IDnsServer server, Uri uri, string source, params object[] extra)
{
    Type type = typeof(App).GetNestedType(name, BindingFlags.NonPublic)!;
    object list = Activator.CreateInstance(type, [server, uri, .. extra])!;
    var cacheField = type.BaseType!.GetField("_listFilePath", BindingFlags.Instance | BindingFlags.NonPublic)!;
    string cache = (string)cacheField.GetValue(list)!;
    Directory.CreateDirectory(Path.GetDirectoryName(cache)!);
    File.Copy(source, cache, overwrite: true);
    return list;
}

static object? Call(object target, string name, object?[] values) => target.GetType()
    .GetMethod(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.Invoke(target, values);

static string? Match(object target, string method, string name)
{
    object?[] values = [name, null];
    return (bool)Call(target, method, values)! ? (string)values[1]! : null;
}

static string Digest(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

static object AssemblyIdentity(Assembly assembly, string expected)
{
    string sha256 = Digest(assembly.Location);
    if (sha256 != expected)
        throw new InvalidDataException($"Reference assembly digest mismatch: {assembly.GetName().Name}");
    return new { identity = assembly.FullName, sha256 };
}

public class ListServer : DispatchProxy
{
    public string Folder { get; set; } = "";
    public bool ObserveHttpErrors { get; set; }
    public int HttpErrors => _httpErrors;
    private int _httpErrors;

    protected override object? Invoke(MethodInfo? method, object?[]? args) => method?.Name switch
    {
        "get_ApplicationFolder" => Folder,
        "get_ServerDomain" => "fixture.example",
        "get_ResponsiblePerson" => new MailAddress("hostadmin@fixture.example"),
        "get_UdpPayloadSize" => (ushort)1232,
        "get_IPv6Mode" => IPv6Mode.Disabled,
        "get_Proxy" => null,
        "WriteLog" when !args!.Any(arg => arg is Exception) => null,
        "WriteLog" when ObserveHttpErrors && args!.Any(arg => arg is HttpRequestException) =>
            CountHttpError(),
        "WriteLog" => throw new InvalidOperationException("Original app reported a list error", args!.OfType<Exception>().Single()),
        _ => throw new NotSupportedException(method?.Name)
    };

    private object? CountHttpError()
    {
        Interlocked.Increment(ref _httpErrors);
        return null;
    }
}
