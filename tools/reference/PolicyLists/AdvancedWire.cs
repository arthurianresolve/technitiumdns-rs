using System.Collections;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AdvancedBlocking;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class AdvancedWire
{
    private const BindingFlags PrivateInstance = BindingFlags.Instance | BindingFlags.NonPublic;

    public static async Task RunAsync(string scratch, string inputPath)
    {
        using var inputs = JsonDocument.Parse(File.ReadAllText(inputPath));
        var root = inputs.RootElement;
        var snapshots = root.GetProperty("queries").EnumerateArray().GroupBy(query => (
            RemovedFeed: query.TryGetProperty("removed_feed", out var removed) ? removed.GetString() : null,
            Reporting: query.TryGetProperty("reporting", out var reporting) ? (bool?)reporting.GetBoolean() : null));
        foreach (var snapshot in snapshots)
            await RunSnapshotAsync(scratch, root, snapshot.Key.RemovedFeed, snapshot.Key.Reporting, snapshot);
    }

    private static async Task RunSnapshotAsync(
        string scratch, JsonElement root, string? removedFeed, bool? reporting, IEnumerable<JsonElement> queries)
    {
        var config = root.GetProperty("config");
        var advanced = config.GetProperty("advanced");
        var feeds = config.GetProperty("feeds").EnumerateArray()
            .Where(feed => Text(feed, "id") != removedFeed)
            .ToDictionary(feed => Text(feed, "id"));
        string cache = Path.Combine(scratch, "blocklists");
        Directory.CreateDirectory(cache);
        foreach (var (id, feed) in feeds)
        {
            string url = new Uri(Text(feed, "url")).AbsoluteUri;
            string digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(url)));
            File.WriteAllText(Path.Combine(cache, digest), Text(root.GetProperty("feed_bodies"), id));
        }

        var groups = advanced.GetProperty("groups").EnumerateArray().Select(group =>
        {
            var members = group.TryGetProperty("feeds", out var entries)
                ? entries.EnumerateArray().Where(rule => Text(rule, "id") != removedFeed).ToArray() : [];
            var response = group.TryGetProperty("response", out var value) ? value : default;
            return new
            {
                name = Text(group, "name"),
                enableBlocking = true,
                allowTxtBlockingReport = reporting ?? group.GetProperty("reporting").GetBoolean(),
                blockAsNxDomain = NxDomain(response),
                blockingAddresses = Addresses(response),
                blocked = Strings(group, "block"),
                allowed = Strings(group, "allow"),
                allowListUrls = members.Where(rule => Matches(feeds[Text(rule, "id")], "advanced_hosts", true))
                    .Select(rule => Text(feeds[Text(rule, "id")], "url")).ToArray(),
                blockListUrls = UrlEntries(members, feeds, "advanced_hosts"),
                adblockListUrls = UrlEntries(members, feeds, "advanced_adblock"),
                allowedRegex = Strings(group, "allow_regex"),
                blockedRegex = Strings(group, "block_regex"),
                regexAllowListUrls = members.Where(rule => Matches(feeds[Text(rule, "id")], "advanced_regex", true))
                    .Select(rule => Text(feeds[Text(rule, "id")], "url")).ToArray(),
                regexBlockListUrls = UrlEntries(members, feeds, "advanced_regex"),
            };
        }).ToArray();
        var networkGroupMap = advanced.GetProperty("networks").EnumerateArray()
            .ToDictionary(rule => Text(rule, "network"), rule => Text(rule, "group"));
        string appConfig = JsonSerializer.Serialize(new
        {
            enableBlocking = true,
            blockingAnswerTtl = 30,
            blockListUrlUpdateIntervalHours = 0,
            blockListUrlUpdateIntervalMinutes = 0,
            localEndPointGroupMap = new Dictionary<string, string>(),
            networkGroupMap, groups,
        });
        var dns = DispatchProxy.Create<IDnsServer, ListServer>();
        ((ListServer)(object)dns).Folder = scratch;
        using var app = new App();
        await app.InitializeAsync(dns, appConfig);
        await WaitForListsAsync(app, feeds.Count);
        var select = typeof(App).GetMethod("GetGroupName", PrivateInstance)!;
        foreach (var input in queries)
        {
            ushort id = input.GetProperty("id").GetUInt16();
            var question = new DnsQuestionRecord(Text(input, "name"),
                Enum.Parse<DnsResourceRecordType>(Text(input, "type")), DnsClass.IN);
            ushort size = input.GetProperty("edns").GetBoolean() ? (ushort)1232 : ushort.MinValue;
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true,
                false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: size);
            string query = Packet(request);
            var client = new IPEndPoint(IPAddress.Parse(Text(input, "client")), 53000);
            string? group = (string?)select.Invoke(app, [request, client]);
            bool allowed = await app.IsAllowedAsync(request, client);
            var response = allowed ? null : await app.ProcessRequestAsync(request, client);
            Console.WriteLine(JsonSerializer.Serialize(new {
                id, group, allowed, query_hex = query, response_hex = response is null ? null : Packet(response),
            }));
        }
    }

    private static async Task WaitForListsAsync(App app, int expected)
    {
        object[] lists = new[] {
                "_allAllowListZones", "_allBlockListZones", "_allAdBlockListZones",
                "_allRegexAllowListZones", "_allRegexBlockListZones"
            }
            .SelectMany(field => ((IDictionary)typeof(App).GetField(field, PrivateInstance)!.GetValue(app)!).Values.Cast<object>())
            .ToArray();
        if (lists.Length != expected)
            throw new InvalidDataException("original app did not create all configured lists");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        while (lists.Any(list => !(bool)list.GetType().BaseType!.GetField("_listZoneLoaded", PrivateInstance)!.GetValue(list)!))
            await Task.Delay(10, deadline.Token);
    }

    private static string Packet(DnsDatagram message)
    {
        using var wire = new MemoryStream();
        message.WriteTo(wire);
        wire.Position = 0;
        _ = DnsDatagram.ReadFrom(wire);
        if (wire.Position != wire.Length)
            throw new InvalidDataException("unparsed bytes in the original app packet");
        return Convert.ToHexStringLower(wire.ToArray());
    }

    private static bool Matches(JsonElement feed, string format, bool allow)
        => Text(feed, "format") == format && (feed.TryGetProperty("mode", out var mode) && mode.GetString() == "allow") == allow;

    private static object[] UrlEntries(JsonElement[] members, Dictionary<string, JsonElement> feeds, string format)
        => members.Where(rule => Matches(feeds[Text(rule, "id")], format, false)).Select(rule =>
        {
            string url = Text(feeds[Text(rule, "id")], "url");
            return rule.TryGetProperty("response", out var response)
                ? (object)new { url, blockAsNxDomain = NxDomain(response), blockingAddresses = Addresses(response) }
                : url;
        }).ToArray();

    private static bool NxDomain(JsonElement response)
        => response.ValueKind == JsonValueKind.Object && Text(response, "kind") == "nx_domain";

    private static string[] Addresses(JsonElement response)
        => response.ValueKind == JsonValueKind.Object ? [.. Strings(response, "ipv4"), .. Strings(response, "ipv6")] : [];

    private static string[] Strings(JsonElement value, string name)
        => value.TryGetProperty(name, out var array) ? array.EnumerateArray().Select(item => item.GetString()!).ToArray() : [];

    private static string Text(JsonElement value, string name) => value.GetProperty(name).GetString()!;
}
