using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AdvancedBlocking;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class RefreshCases
{
    public static async Task RunAsync(string scratch, string phase, string endpoint, string inputPath)
    {
        if (phase is not ("refresh" or "restart"))
            throw new ArgumentException("Unknown refresh phase", nameof(phase));
        using var inputs = JsonDocument.Parse(File.ReadAllText(inputPath));
        string[] names = inputs.RootElement.GetProperty("names").EnumerateArray().Select(n => n.GetString()!).ToArray();
        foreach (var variant in inputs.RootElement.GetProperty("variants").EnumerateObject())
        {
            await ObserveCoreAsync(scratch, endpoint, phase, variant.Name, names);
            await ObserveAppAsync(scratch, endpoint, phase, variant.Name, names);
        }
    }

    private static async Task ObserveCoreAsync(string scratch, string endpoint, string phase, string variant, string[] names)
    {
        var dir = Path.Combine(scratch, "core", variant);
        Directory.CreateDirectory(dir);
        string[] urls = FeedUrls(endpoint, "core", variant);
        await using var log = new LogManager(true, dir);
        await using var server = new DnsServer(dir, dir, new IPEndPoint(IPAddress.Loopback, 54054), log, "fixture.example");
        var core = server.BlockListZoneManager;

        void Snapshot(string stage, bool? checkedNow)
        {
            var matches = names.Select(name => {
                var question = new[] { new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN) };
                var request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false,
                    true, false, false, false, DnsResponseCode.NoError, question);
                object?[] lookup = [request.Question[0].Name, null];
                var feeds = (List<Uri>?)Invoke(core, "IsZoneBlocked", lookup);
                string[] sources = feeds?.Select(uri => uri.Segments[^1]).Order().ToArray() ?? [];
                bool blocked = core.Query(request) is not null;
                if (blocked != (sources.Length > 0))
                    throw new InvalidDataException("Core query and source attribution disagree");
                return new Match(name, blocked, sources);
            }).ToArray();
            Emit(variant, "core", stage, urls, dir, matches, checkedNow, null,
                core.BlockListLastUpdatedOn == default ? null : core.BlockListLastUpdatedOn);
        }

        if (phase == "restart")
        {
            core.LoadConfigFile();
            if (!core.BlockListUrls.SequenceEqual(urls) || core.BlockListUpdateEnabled)
                throw new InvalidDataException("Core restart failed to restore the saved feed configuration");
            await ObserveAsync(() => Invoke(core, "IsZoneBlocked", "a-new.lab.example.com", null) is not null);
            Snapshot(phase, null);
            return;
        }

        core.BlockListUpdateIntervalHours = 0;
        core.BlockListUrls = urls;
        foreach (string stage in new[] { "initial", "updated" })
        {
            var previous = core.BlockListLastUpdatedOn;
            var start = DateTime.UtcNow;
            core.ForceUpdateBlockLists();
            await ObserveAsync(() => core.BlockListLastUpdatedOn > previous);
            bool checkedNow = core.BlockListLastUpdatedOn >= start && core.BlockListLastUpdatedOn <= DateTime.UtcNow;
            Snapshot(stage, checkedNow);
        }
        core.SaveConfigFile();
    }

    private static async Task ObserveAppAsync(string scratch, string endpoint, string phase, string variant, string[] names)
    {
        string dir = Path.Combine(scratch, "advanced", variant);
        Directory.CreateDirectory(Path.Combine(dir, "blocklists"));
        var server = DispatchProxy.Create<IDnsServer, ListServer>();
        var observed = (ListServer)(object)server;
        observed.Folder = dir;
        observed.ObserveHttpErrors = true;
        var type = typeof(App).GetNestedType("AdBlockList", BindingFlags.NonPublic)!;
        string[] urls = FeedUrls(endpoint, "advanced", variant);
        object[] lists = urls.Select(url => Activator.CreateInstance(type, server, new Uri(url))!).ToArray();

        void Snapshot(string stage, bool[]? downloaded)
        {
            Match[] matches = names.Select(name => {
                string[] sources = lists.Select((list, index) => (list, index))
                    .Where(entry => IsMatch(entry.list, name))
                    .Select(entry => entry.index == 0 ? "A" : "B").ToArray();
                return new Match(name, sources.Length > 0, sources);
            }).ToArray();
            Emit(variant, "advanced", stage, urls, dir, matches, null, downloaded, null, observed.HttpErrors);
        }

        await Task.WhenAll(lists.Select(list => (Task)Invoke(list, "LoadAsync")!));
        Snapshot(phase == "restart" ? "restart" : "initial", null);
        if (phase == "refresh")
        {
            bool[] downloaded = await Task.WhenAll(lists.Select(list => (Task<bool>)Invoke(list, "UpdateAsync")!));
            Snapshot("updated", downloaded);
        }
    }

    private static void Emit(string variant, string backend, string stage, string[] urls, string dir,
        Match[] matched, bool? checkedNow, bool[]? downloaded, DateTime? lastCheck, int? httpErrors = null)
    {
        var files = urls.Select((url, index) => {
            string key = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(url)));
            string path = Path.Combine(dir, "blocklists", key);
            return new {
                feed = index == 0 ? "A" : "B",
                digest = File.Exists(path) ? Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path))) : null,
                modified = File.Exists(path) ? File.GetLastWriteTimeUtc(path).ToString("O") : null
            };
        }).ToArray();
        Console.WriteLine(JsonSerializer.Serialize(new {
            variant, backend, stage, files, matched, checked_now = checkedNow, downloaded,
            last_check_ticks = lastCheck?.Ticks, http_errors = httpErrors
        }));
    }

    private static async Task ObserveAsync(Func<bool> complete)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        while (!complete())
            await Task.Delay(10, timeout.Token);
    }

    private static string[] FeedUrls(string endpoint, string backend, string variant) =>
        [$"{endpoint}/{backend}/{variant}/A", $"{endpoint}/{backend}/{variant}/B"];

    private static object? Invoke(object target, string name, params object?[] values) => target.GetType()
        .GetMethod(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!.Invoke(target, values);

    private static bool IsMatch(object list, string name) => (bool)Invoke(list, "IsZoneBlocked", name, null)!;

    private sealed record Match(string name, bool blocked, string[] sources);
}
