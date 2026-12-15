using System.Net;
using System.Reflection;
using System.Text.Json;
using AdvancedBlocking;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class AdvancedSelector
{
    public static async Task RunAsync(string scratch, string inputPath)
    {
        using var inputs = JsonDocument.Parse(File.ReadAllText(inputPath));
        var root = inputs.RootElement;
        var networkGroupMap = root.GetProperty("client_rules").EnumerateObject().ToDictionary(row => row.Name, row => row.Value.GetString()!);
        var listenerRules = root.GetProperty("listener_rules").EnumerateArray().ToArray();
        var groups = networkGroupMap.Values.Concat(listenerRules.Select(row => row.GetProperty("group").GetString()!)).Distinct().Select(name => new {
            name,
            enableBlocking = true,
            allowTxtBlockingReport = true,
            blockAsNxDomain = true,
            blocked = new[] { "policy.lab.example.com" },
            allowed = name == "narrow4" ? new[] { "allowed.policy.lab.example.com" } : [],
            allowListUrls = Array.Empty<string>(),
            blockListUrls = Array.Empty<string>(),
            allowedRegex = Array.Empty<string>(),
            blockedRegex = Array.Empty<string>(),
            regexAllowListUrls = Array.Empty<string>(),
            regexBlockListUrls = Array.Empty<string>(),
            adblockListUrls = Array.Empty<string>()
        }).ToArray();
        var dns = DispatchProxy.Create<IDnsServer, ListServer>();
        ((ListServer)(object)dns).Folder = scratch;
        var select = typeof(App).GetMethod("GetGroupName", BindingFlags.Instance | BindingFlags.NonPublic)!;
        foreach (var snapshot in root.GetProperty("snapshots").EnumerateArray())
        {
            string revision = snapshot.GetString()!;
            var ruleOrder = revision switch {
                "wildcard-first" => listenerRules.AsEnumerable(),
                "exact-first" => listenerRules.Reverse(),
                _ => throw new InvalidDataException("unknown listener order")
            };
            var localEndPointGroupMap = ruleOrder.ToDictionary(ListenerKey, row => row.GetProperty("group").GetString()!);
            string config = JsonSerializer.Serialize(new {
                enableBlocking = true,
                blockingAnswerTtl = 30,
                blockListUrlUpdateIntervalHours = 0,
                blockListUrlUpdateIntervalMinutes = 0,
                localEndPointGroupMap,
                networkGroupMap,
                groups
            });
            using var app = new App();
            await app.InitializeAsync(dns, config);
            foreach (var query in root.GetProperty("queries").EnumerateArray())
            {
                string name = query.TryGetProperty("name", out var nameValue) ? nameValue.GetString()! : "policy.lab.example.com";
                var request = new DnsDatagram(1, false, DnsOpcode.StandardQuery, false, false, true,
                    false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.TXT, DnsClass.IN)]);
                if (query.TryGetProperty("ip", out var ip))
                {
                    var endpoint = new IPEndPoint(IPAddress.Parse(ip.GetString()!), query.GetProperty("port").GetInt32());
                    var listener = query.TryGetProperty("doh", out var uri)
                        ? new NameServerAddress(new Uri(uri.GetString()!), endpoint.Address)
                        : query.TryGetProperty("host", out var hostname)
                            ? new NameServerAddress(hostname.GetString()!, endpoint, DnsTransportProtocol.Tls)
                            : new NameServerAddress(endpoint);
                    request.SetMetadata(listener);
                }
                var client = new IPEndPoint(IPAddress.Parse(query.GetProperty("client").GetString()!), 53000);
                string? group = (string?)select.Invoke(app, [request, client]);
                bool allowed = await app.IsAllowedAsync(request, client);
                var answer = allowed ? null : await app.ProcessRequestAsync(request, client);
                string[] reports = [];
                if (answer is not null)
                {
                    using var wire = new MemoryStream();
                    answer.WriteTo(wire);
                    wire.Position = 0;
                    var decoded = DnsDatagram.ReadFrom(wire);
                    if (wire.Position != wire.Length)
                        throw new InvalidDataException("unparsed bytes in the original group report");
                    reports = decoded.Answer.Select(record => ((DnsTXTRecordData)record.RDATA).GetText()).ToArray();
                }
                Console.WriteLine(JsonSerializer.Serialize(new {
                    snapshot = revision,
                    id = query.GetProperty("id").GetString(),
                    group,
                    allowed,
                    reports
                }));
            }
        }
    }

    private static string ListenerKey(JsonElement row)
    {
        string address = row.GetProperty("address").GetString()!;
        int port = row.GetProperty("port").GetInt32();
        if (row.GetProperty("kind").GetString() == "ip")
            return new IPEndPoint(IPAddress.Parse(address), port).ToString();
        return port == 0 ? address : $"{address}:{port}";
    }
}
