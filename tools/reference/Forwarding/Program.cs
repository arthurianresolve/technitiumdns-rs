using System.Collections;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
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
foreach (var snapshot in config.GetProperty("snapshots").EnumerateObject())
{
    using var app = new App();
    await app.InitializeAsync(server, JsonSerializer.Serialize(new {
        networkGroupMap = networks,
        forwarders = config.GetProperty("forwarders"),
        proxyServers = Array.Empty<object>(),
        groups = new[] {
            new { name = "primary", forwardings = snapshot.Value, adguardUpstreams = Array.Empty<object>() },
            new { name = "narrow", forwardings = config.GetProperty("narrowRules"), adguardUpstreams = Array.Empty<object>() },
        },
    }));
    var groups = (IDictionary)typeof(App).GetField("_groups", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(app)!;
    foreach (var input in config.GetProperty("queries").EnumerateArray())
    {
        string name = input.GetProperty("name").GetString()!;
        observer.Served = input.GetProperty("locallyServed").GetBoolean() ? name : null;
        observer.Checks = 0;
        bool rd = input.GetProperty("rd").GetBoolean();
        var request = new DnsDatagram(100, false, DnsOpcode.StandardQuery, false, false, rd,
            false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)]);
        var client = new IPEndPoint(IPAddress.Parse(input.GetProperty("client").GetString()!), 53000);
        var response = await app.ProcessRequestAsync(request, client, DnsTransportProtocol.Udp, true);
        var shadow = request.GetEDnsClientSubnetOption();
        string? network = shadow is null ? null : $"{shadow.Address}/{shadow.SourcePrefixLength}";
        string? groupName = network is null ? null : networks[network];
        string? rule = null;
        if (groupName is not null)
        {
            object group = groups[groupName]!;
            object?[] values = [name, null, null];
            if (!(bool)group.GetType().GetMethod("TryGetForwarderRecords")!.Invoke(group, values)!)
                throw new InvalidDataException("selected forwarder group cannot explain the route");
            rule = (string)values[2]!;
        }
        var routes = response?.Authority.Select(record => {
            var route = (DnsForwarderRecordData)record.RDATA;
            return new { protocol = route.Protocol.ToString(), forwarder = route.Forwarder, validation = route.DnssecValidation };
        });
        Console.WriteLine(JsonSerializer.Serialize(new {
            snapshot = snapshot.Name, id = input.GetProperty("id").GetString(), network, group = groupName, rule, routes,
            local_checks = observer.Checks, public_ecs = request.GetEDnsClientSubnetOption(noShadow: true) is not null,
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
    public string? Served { get; set; }
    public int Checks { get; set; }

    protected override object? Invoke(MethodInfo? method, object?[]? args)
    {
        if (method?.Name != "IsLocallyServedZone")
            throw new NotSupportedException(method?.Name);
        Checks++;
        return StringComparer.OrdinalIgnoreCase.Equals((string)args![0]!, Served);
    }
}
