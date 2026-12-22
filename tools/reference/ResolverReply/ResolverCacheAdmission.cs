using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverCacheAdmission
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies,
        bool maintenance = false)
    {
        string[] names = spec.GetProperty("names").EnumerateArray().Select(item => item.GetString()!).ToArray();
        IPAddress[] answers = spec.GetProperty("answers").EnumerateArray()
            .Select(item => IPAddress.Parse(item.GetString()!)).ToArray();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var steps = spec.GetProperty("steps").EnumerateArray().Select(item => item.GetString()!).ToArray();
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var peer = new UdpClient(peerEndpoint);
        using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        control.Connect(peerEndpoint);
        client.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = server.ClientTimeout = 1000;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        server.CacheZoneManager.MaximumEntries = spec.GetProperty("max_entries").GetInt64();
        server.CacheZoneManager.MinimumRecordTtl = 0;
        await server.StartAsync(true);
        long initialEntries = server.CacheZoneManager.TotalEntries;
        if (initialEntries != 0)
            throw new InvalidDataException("Cache admission fixture did not start empty");

        byte[] marker = [0x73, 0x35, 0x63];
        await control.SendAsync(marker, timeout.Token);
        var observed = await peer.ReceiveAsync(timeout.Token);
        if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
            !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
            throw new InvalidDataException("Cache admission peer observer control failed");

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = System.Globalization.CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/Forwarder", case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true, forwarder_peer = peerEndpoint.ToString(),
            max_entries = server.CacheZoneManager.MaximumEntries,
            initial_entries = initialEntries, observation_ms = observationMs,
        }));

        var pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
        var rows = new List<object>();
        object? maintenanceRow = null;
        for (int index = 0; index < steps.Length; index++)
        {
            if (index == 2 && spec.TryGetProperty("age_gap_ms", out _))
                await Task.Delay(spec.GetProperty("age_gap_ms").GetInt32(), timeout.Token);
            if (maintenance && index == 4)
            {
                int removed = server.CacheZoneManager.RemoveExpiredRecords();
                var remaining = names.SelectMany(candidate => {
                    var records = new List<DnsResourceRecord>();
                    server.CacheZoneManager.ListAllRecords(candidate, records);
                    return records.Where(record => record.Type == DnsResourceRecordType.A)
                        .Select(record => new {
                            name = candidate, address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                            ttl = record.TTL, expired = record.IsExpired(false),
                        });
                }).OrderBy(record => record.name, StringComparer.Ordinal).ToArray();
                maintenanceRow = new {
                    after_step = index - 1, removed_entries = removed,
                    cache_entries = server.CacheZoneManager.TotalEntries, retained = remaining,
                };
            }
            string label = steps[index];
            int nameIndex = label switch { "a" => 0, "b" => 1, "c" => 2,
                _ => throw new InvalidDataException("Unknown cache admission label") };
            string name = names[nameIndex];
            var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
            ushort id = checked((ushort)(firstId + index));
            byte[] request = Wire(new DnsDatagram(id, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError,
                [question], udpPayloadSize: limit));
            await client.SendAsync(request, timeout.Token);
            var clientTask = client.ReceiveAsync(timeout.Token).AsTask();
            var first = await Task.WhenAny(clientTask, pendingPeer);
            object? peerRow = null;
            if (first == pendingPeer)
            {
                var forwarded = await pendingPeer;
                var query = Read(forwarded.Buffer);
                if (query.IsResponse || query.Question.Count != 1 || !query.Question.Single().Equals(question))
                    throw new InvalidDataException("Cache admission peer question differs");
                byte[] response = Wire(new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
                    false, false, query.RecursionDesired, true, false, false,
                    DnsResponseCode.NoError, query.Question,
                    [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                        spec.TryGetProperty("ttls", out var ttls) ? ttls[nameIndex].GetUInt32() : ttl, new DnsARecordData(answers[nameIndex]))], udpPayloadSize: limit));
                await peer.SendAsync(response, forwarded.RemoteEndPoint, timeout.Token);
                peerRow = new {
                    query_hex = Convert.ToHexStringLower(forwarded.Buffer),
                    response_hex = Convert.ToHexStringLower(response),
                    requester = forwarded.RemoteEndPoint.ToString(),
                };
                pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
            }
            var received = await clientTask;
            var reply = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(endpoint) || !reply.IsResponse ||
                reply.Identifier != id || reply.Question.Count != 1 || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated cache admission client reply");
            if (peerRow is null)
            {
                var quiet = Task.Delay(observationMs, timeout.Token);
                if (pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, quiet) != quiet)
                    throw new InvalidDataException("Cache admission peer request arrived after warm reply");
            }
            var retained = names.SelectMany(candidate => {
                var records = new List<DnsResourceRecord>();
                server.CacheZoneManager.ListAllRecords(candidate, records);
                return records.Where(record => record.Type == DnsResourceRecordType.A)
                    .Select(record => new {
                        name = candidate, address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                        ttl = record.TTL, expired = record.IsExpired(false),
                    });
            }).OrderBy(record => record.name, StringComparer.Ordinal).ToArray();
            rows.Add(new {
                step = label, query_hex = Convert.ToHexStringLower(request),
                response_hex = Convert.ToHexStringLower(received.Buffer),
                peer_requests = peerRow is null ? 0 : 1, peer = peerRow,
                cache_entries = server.CacheZoneManager.TotalEntries, retained,
            });
        }
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        if (maintenance)
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), rows,
                maintenance = maintenanceRow,
            }));
        else
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), rows,
            }));
    }

    private static byte[] Wire(DnsDatagram packet)
    {
        using var output = new MemoryStream();
        packet.WriteTo(output);
        return output.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var input = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(input);
        if (input.Position != input.Length)
            throw new InvalidDataException("Unconsumed cache admission packet bytes");
        return packet;
    }
}
