using System.Collections;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length is not (5 or 6) || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Supply an outer namespace, the S00 manifest, app and common assembly digests and case inputs");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
var pins = manifest.RootElement.GetProperty("build_sha256");
var assemblies = new[] {
    Identity(typeof(DnsServer).Assembly, pins.GetProperty("DnsServerCore").GetString()!),
    Identity(typeof(DnsDatagram).Assembly, pins.GetProperty("TechnitiumLibrary.Net").GetString()!),
    Identity(typeof(IDnsServer).Assembly, args[3]),
    Identity(typeof(App).Assembly, args[2]),
};
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
}));

using var inputs = JsonDocument.Parse(File.ReadAllText(args[4]));
var config = inputs.RootElement;
var networks = config.GetProperty("networkGroupMap").EnumerateObject()
    .ToDictionary(item => item.Name, item => item.Value.GetString()!);
var server = DispatchProxy.Create<IDnsServer, LocalObserver>();
var observer = (LocalObserver)(object)server;
var adguard = config.TryGetProperty("adguard", out var settings) ? settings : default;
var captureStartup = config.TryGetProperty("startupErrors", out var startupErrors);
if ((adguard.ValueKind == JsonValueKind.Object) != (args.Length == 6))
    throw new ArgumentException("Supply a scratch folder for the AdGuard fixture");
if (args.Length == 6)
    observer.Folder = args[5];
var noFiles = JsonSerializer.SerializeToElement(Array.Empty<object>());
using var reloadApp = new App();
int generation = 0;
foreach (var snapshot in config.GetProperty("snapshots").EnumerateObject())
{
    using var freshApp = new App();
    var app = freshApp;
    JsonElement files = noFiles;
    string[] staged = [];
    HashSet<string>? selectedQueries = null;
    if (args.Length == 6)
    {
        var stage = adguard.GetProperty("stages").GetProperty(snapshot.Name);
        if (stage.GetProperty("reuse").GetBoolean())
            app = reloadApp;
        var revisionTime = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMinutes(++generation);
        var configs = stage.GetProperty("files").EnumerateArray().Select(file =>
        {
            string name = file.GetProperty("file").GetString()!;
            if (name.Length == 0 || name != Path.GetFileName(name) || name is "." or "..")
                throw new InvalidDataException("AdGuard fixture files must use a leaf name");
            string key = file.GetProperty("body").GetString()!;
            string body = adguard.GetProperty("bodies").GetProperty(key).GetString()!;
            string path = Path.Combine(observer.Folder, name);
            var encoding = file.TryGetProperty("encoding", out var selected) ? selected.GetString() switch
            {
                "utf8-bom" => new UTF8Encoding(true),
                "utf16-le" => new UnicodeEncoding(false, true),
                "utf16-be" => new UnicodeEncoding(true, true),
                "utf32-le" => new UTF32Encoding(false, true),
                "utf32-be" => new UTF32Encoding(true, true),
                _ => throw new InvalidDataException("Unknown AdGuard fixture encoding"),
            } : (Encoding)new UTF8Encoding(false);
            File.WriteAllText(path, body, encoding);
            File.SetLastWriteTimeUtc(path, revisionTime);
            return new { configFile = name, dnssecValidation = file.GetProperty("validation").GetBoolean() };
        }).ToArray();
        observer.Loads.Clear();
        staged = configs.Select(file => file.configFile).ToArray();
        files = JsonSerializer.SerializeToElement(configs);
        if (stage.TryGetProperty("queries", out var ids))
            selectedQueries = ids.EnumerateArray().Select(id => id.GetString()!).ToHashSet();
    }
    string appConfig = JsonSerializer.Serialize(new {
        networkGroupMap = networks,
        forwarders = config.GetProperty("forwarders"),
        proxyServers = Array.Empty<object>(),
        groups = new[] {
            new { name = "primary", forwardings = snapshot.Value, adguardUpstreams = files },
            new { name = "narrow", forwardings = config.GetProperty("narrowRules"), adguardUpstreams = noFiles },
        },
    });
    try
    {
        await app.InitializeAsync(server, appConfig);
    }
    catch (Exception error) when (captureStartup && startupErrors.TryGetProperty(snapshot.Name, out _))
    {
        Console.WriteLine(JsonSerializer.Serialize(new { snapshot = snapshot.Name, init_error = error.GetType().FullName }));
        continue;
    }
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
    while (staged.Any(name => !observer.Loads.ContainsKey(name)))
        await Task.Delay(10, deadline.Token);
    var fileLoads = staged.Select(name => new { file = name, loaded = observer.Loads[name] }).ToArray();
    var groups = (IDictionary)typeof(App).GetField("_groups", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(app)!;
    foreach (var input in config.GetProperty("queries").EnumerateArray())
    {
        string id = input.GetProperty("id").GetString()!;
        if (selectedQueries is not null && !selectedQueries.Contains(id))
            continue;
        var question = new DnsQuestionRecord(input.GetProperty("name").GetString()!, DnsResourceRecordType.A, DnsClass.IN);
        observer.Served = input.GetProperty("locallyServed").GetBoolean() ? question.Name : null;
        observer.Checks = 0;
        bool rd = input.GetProperty("rd").GetBoolean();
        var request = new DnsDatagram(100, false, DnsOpcode.StandardQuery, false, false, rd,
            false, false, false, DnsResponseCode.NoError, [question]);
        var client = new IPEndPoint(IPAddress.Parse(input.GetProperty("client").GetString()!), 53000);
        var response = await app.ProcessRequestAsync(request, client, DnsTransportProtocol.Udp, true);
        var shadow = request.GetEDnsClientSubnetOption();
        string? network = shadow is null ? null : $"{shadow.Address}/{shadow.SourcePrefixLength}";
        string? groupName = network is null ? null : networks[network];
        string? rule = null;
        if (groupName is not null)
        {
            object group = groups[groupName]!;
            object?[] values = [question.Name, null, null];
            if (!(bool)group.GetType().GetMethod("TryGetForwarderRecords")!.Invoke(group, values)!)
                throw new InvalidDataException("selected forwarder group cannot explain the route");
            rule = (string)values[2]!;
        }
        var routes = response?.Authority.Select(record => {
            var route = (DnsForwarderRecordData)record.RDATA;
            return new { protocol = route.Protocol.ToString(), forwarder = route.Forwarder, validation = route.DnssecValidation };
        });
        var observation = new {
            snapshot = snapshot.Name, id, network, group = groupName, rule, routes,
            local_checks = observer.Checks, public_ecs = request.GetEDnsClientSubnetOption(noShadow: true) is not null,
        };
        if (args.Length == 5)
        {
            Console.WriteLine(JsonSerializer.Serialize(observation));
            continue;
        }
        Console.WriteLine(JsonSerializer.Serialize(new {
            observation.snapshot, observation.id, observation.network, observation.group, observation.rule,
            observation.routes, observation.local_checks, observation.public_ecs, file_loads = fileLoads,
        }));
    }
}

static object Identity(Assembly assembly, string expected)
{
    var digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    if (digest != expected)
        throw new InvalidDataException("Unexpected digest for " + assembly.FullName);
    return new { identity = assembly.FullName, sha256 = digest };
}

public class LocalObserver : DispatchProxy
{
    public string Folder { get; set; } = "";
    public ConcurrentDictionary<string, bool> Loads { get; } = new();
    public string? Served { get; set; }
    public int Checks { get; set; }

    protected override object? Invoke(MethodInfo? method, object?[]? args)
    {
        if (method?.Name == "get_ApplicationFolder")
            return Folder;
        if (method?.Name == "WriteLog" && args![0] is string entry)
        {
            const string success = "The app has successfully loaded AdGuard Upstreams config file: ";
            const string failure = "The app failed to read AdGuard Upstreams config file: ";
            if (entry.StartsWith(success, StringComparison.Ordinal))
                Loads[Path.GetFileName(entry[success.Length..])] = true;
            else if (entry.StartsWith(failure, StringComparison.Ordinal))
            {
                Console.Error.WriteLine(string.Join(" ", args));
                Loads[Path.GetFileName(entry[failure.Length..])] = false;
            }
            return null;
        }
        if (method?.Name != "IsLocallyServedZone")
            throw new NotSupportedException(method?.Name);
        Checks++;
        return StringComparer.OrdinalIgnoreCase.Equals((string)args![0]!, Served);
    }
}
