using System.Collections;
using System.Net;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;

internal sealed class AdvancedBlockingFixture
{
    private const string AppName = "AdvancedBlockingApp";
    private const string InstalledName = "Advanced Blocking";
    private const BindingFlags InstancePrivate = BindingFlags.Instance | BindingFlags.NonPublic;
    private readonly JsonElement config;
    private readonly string appProject;
    private readonly byte[] dll;
    private readonly Guid module;

    public AssemblyIdentity[] Assemblies { get; }

    internal AdvancedBlockingFixture(JsonElement config, string appProject, string manifestPath)
    {
        this.config = config;
        this.appProject = appProject;
        string path = Path.Combine(appProject, AppName + ".dll");
        using var manifest = JsonDocument.Parse(File.ReadAllText(manifestPath));
        var pins = manifest.RootElement.GetProperty("provenance").GetProperty("assemblies")
            .EnumerateArray().ToDictionary(item => item.GetProperty("identity").GetString()!.Split(',')[0]);
        dll = File.ReadAllBytes(path);
        string appSha = Convert.ToHexStringLower(SHA256.HashData(dll));
        var appAssembly = AssemblyName.GetAssemblyName(path);
        var common = typeof(IDnsRequestBlockingHandler).Assembly;
        string commonSha = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(common.Location)));
        Assemblies = [
            Verify(appAssembly.FullName, appSha),
            Verify(common.FullName!, commonSha),
        ];
        using var executable = new PEReader(new MemoryStream(dll, writable: false));
        var metadata = executable.GetMetadataReader();
        module = metadata.GetGuid(metadata.GetModuleDefinition().Mvid);

        AssemblyIdentity Verify(string identity, string sha)
        {
            var pin = pins[identity.Split(',')[0]];
            if (identity != pin.GetProperty("identity").GetString() || sha != pin.GetProperty("sha256").GetString())
                throw new InvalidDataException($"Reference assembly identity mismatch: {identity}");
            return new AssemblyIdentity(identity, sha);
        }
    }

    internal async Task<IDnsRequestBlockingHandler> InstallAsync(DnsServer server, string folder, JsonElement item, uint ttl)
    {
        string application = Path.Combine(folder, "apps", InstalledName);
        Directory.CreateDirectory(application);
        File.WriteAllBytes(Path.Combine(application, AppName + ".dll"), dll);
        File.Copy(Path.Combine(appProject, AppName + ".deps.json"), Path.Combine(application, AppName + ".deps.json"));
        var groupRules = item.GetProperty("rules");
        var groups = config.GetProperty("groups").EnumerateArray().Select(group =>
        {
            string name = group.GetProperty("name").GetString()!;
            var addresses = group.GetProperty("addresses");
            groupRules.TryGetProperty(name, out var rules);
            return new {
                name, enableBlocking = true, allowTxtBlockingReport = group.GetProperty("reporting").GetBoolean(),
                blockAsNxDomain = addresses.ValueKind == JsonValueKind.Null,
                blockingAddresses = addresses.ValueKind == JsonValueKind.Null
                    ? Array.Empty<string>() : addresses.Deserialize<string[]>()!,
                blocked = rules.ValueKind == JsonValueKind.Undefined ? [] : rules.GetProperty("block").Deserialize<string[]>()!,
                allowed = rules.ValueKind == JsonValueKind.Undefined ? [] : rules.GetProperty("allow").Deserialize<string[]>()!,
                allowListUrls = Array.Empty<string>(), blockListUrls = Array.Empty<string>(),
                allowedRegex = Array.Empty<string>(), blockedRegex = Array.Empty<string>(),
                regexAllowListUrls = Array.Empty<string>(), regexBlockListUrls = Array.Empty<string>(),
                adblockListUrls = Array.Empty<string>(),
            };
        }).ToArray();
        var listeners = item.TryGetProperty("listeners", out var map)
            ? map.Deserialize<Dictionary<string, string>>()!
            : new Dictionary<string, string>();
        File.WriteAllText(Path.Combine(application, "dnsApp.config"), JsonSerializer.Serialize(new {
            enableBlocking = true, blockingAnswerTtl = ttl,
            blockListUrlUpdateIntervalHours = 0, blockListUrlUpdateIntervalMinutes = 0,
            networkGroupMap = config.GetProperty("networks"),
            localEndPointGroupMap = listeners, groups,
        }));
        await server.DnsApplicationManager.LoadAllApplicationsAsync();
        var handler = server.DnsApplicationManager.DnsRequestBlockingHandlers.Single();
        if (handler.GetType().Assembly.ManifestModule.ModuleVersionId != module)
            throw new InvalidDataException("Active blocking handler differs from the verified application module");
        if (handler.GetType().GetField("_groups", InstancePrivate)!.GetValue(handler) is not IDictionary initialized
            || initialized.Count != groups.Length || groups.Any(group => !initialized.Contains(group.name)))
            throw new InvalidDataException("The original app did not initialize the configured groups");
        return handler;
    }

    internal static string? ObserveGroup(IDnsRequestBlockingHandler handler, DnsDatagram request,
        IPEndPoint client, IPEndPoint listener)
    {
        request.SetMetadata(new NameServerAddress(listener));
        return (string?)handler.GetType().GetMethod("GetGroupName", InstancePrivate)!.Invoke(handler, [request, client]);
    }
}

internal sealed record AssemblyIdentity(string identity, string sha256);
