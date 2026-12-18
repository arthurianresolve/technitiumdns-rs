using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsZeroDenial
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort nextId = spec.GetProperty("first_id").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var peer = new UdpClient(peerEndpoint);
        using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        control.Connect(peerEndpoint);
        client.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = false;
        server.ServeStale = true;
        server.EDnsClientSubnet = true;
        server.EDnsClientSubnetIPv4PrefixLength = spec.GetProperty("max_source").GetByte();
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1000;
        server.ClientTimeout = 1500;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        server.CacheZoneManager.MinimumRecordTtl = 0;
        server.CacheZoneManager.ServeStaleTtl = spec.GetProperty("stale_window").GetUInt32();
        await server.StartAsync(true);

        byte[] marker = [0x73, 0x35, 0x7a];
        await control.SendAsync(marker, timeout.Token);
        var observed = await peer.ReceiveAsync(timeout.Token);
        if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
            !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
            throw new InvalidDataException("Zero-denial peer observer control failed");

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = System.Globalization.CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/Forwarder", case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true, forwarder_peer = peerEndpoint.ToString(),
            max_source = server.EDnsClientSubnetIPv4PrefixLength, observation_ms = observationMs,
        }));

        var pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
        foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
        {
            server.CacheZoneManager.Flush();
            string name = scenario.GetProperty("name").GetString()!;
            string zone = scenario.GetProperty("zone").GetString()!;
            string kind = scenario.GetProperty("kind").GetString()!;
            var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
            var rows = new List<object>();
            var steps = scenario.GetProperty("steps").EnumerateArray().ToArray();
            long initialEntries = server.CacheZoneManager.TotalEntries;
            object[] initialStored = Stored();
            if (initialEntries != 0 || initialStored.Length != 0)
                throw new InvalidDataException("Zero-denial scenario did not start with an empty cache");
            object? beforeCovered = null;
            for (int index = 0; index < steps.Length; index++)
            {
                if (index == 2)
                    await Task.Delay(spec.GetProperty("expiry_wait_ms").GetInt32(), timeout.Token);
                if (index == 3)
                {
                    beforeCovered = new {
                        stored = Stored(),
                        covered_fresh = Direct(steps[3], false),
                        covered_stale = Direct(steps[3], true),
                        disjoint_fresh = Direct(steps[4], false),
                        disjoint_stale = Direct(steps[4], true),
                    };
                }

                var step = steps[index];
                ushort id = nextId++;
                byte[] queryBytes = Wire(Request(step, id));
                await client.SendAsync(queryBytes, timeout.Token);
                var clientTask = client.ReceiveAsync(timeout.Token).AsTask();
                var first = await Task.WhenAny(clientTask, pendingPeer);
                object? peerRow = null;
                bool peerAfterClient = false;
                if (first == pendingPeer)
                {
                    peerRow = await Respond(await pendingPeer, step);
                    pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
                }
                var received = await clientTask;
                var reply = Read(received.Buffer);
                if (!received.RemoteEndPoint.Equals(endpoint) || !reply.IsResponse ||
                    reply.Identifier != id || reply.Question.Count != 1 ||
                    !reply.Question.Single().Equals(question))
                    throw new InvalidDataException("Uncorrelated zero-denial client reply");
                if (peerRow is null)
                {
                    var quiet = Task.Delay(observationMs, timeout.Token);
                    if (pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, quiet) == pendingPeer)
                    {
                        peerRow = await Respond(await pendingPeer, step);
                        pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
                        peerAfterClient = true;
                    }
                }
                rows.Add(new {
                    id = step.GetProperty("id").GetString(), query_hex = Hex(queryBytes),
                    response_hex = Hex(received.Buffer), peer_requests = peerRow is null ? 0 : 1,
                    peer = peerRow, peer_after_client = peerAfterClient, stored_after = Stored(),
                });
            }
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), scenario = kind, name,
                initial_entries = initialEntries, initial_stored = initialStored,
                rows, before_covered = beforeCovered,
            }));

            DnsDatagram Request(JsonElement step, ushort id) => new(id, false,
                DnsOpcode.StandardQuery, false, false, true, false, false, false,
                DnsResponseCode.NoError, [question], udpPayloadSize: limit,
                options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                    step.GetProperty("source").GetByte(), 0,
                    IPAddress.Parse(step.GetProperty("address").GetString()!)));

            object? Direct(JsonElement step, bool stale)
            {
                var request = Request(step, 0);
                var answer = server.CacheZoneManager.Query(request, stale);
                if (answer is null)
                    return null;
                return new {
                    response_hex = Hex(Wire(answer)), rcode = answer.RCODE.ToString(),
                    answers = answer.Answer.Select(record => new {
                        type = record.Type.ToString(), ttl = record.TTL,
                        address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                    }).ToArray(),
                    authority = answer.Authority.Select(record => new {
                        type = record.Type.ToString(), ttl = record.TTL,
                        soa_minimum = (record.RDATA as DnsSOARecordData)?.Minimum,
                    }).ToArray(),
                };
            }

            object[] Stored()
            {
                var records = new List<DnsResourceRecord>();
                server.CacheZoneManager.ListAllRecords(name, records);
                return records.Select(record => {
                    var special = record.RDATA as DnsCache.DnsSpecialCacheRecordData;
                    return (object)new {
                        type = record.Type.ToString(),
                        special = special?.Type.ToString(), special_rcode = special?.RCODE.ToString(),
                        scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                        address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                        ttl = record.TTL, original_ttl = record.OriginalTtlValue,
                        expired = record.IsExpired(false), stale = record.IsStale,
                        soa_ttl = special?.Authority.FirstOrDefault(rr => rr.Type == DnsResourceRecordType.SOA)?.TTL,
                        soa_minimum = (special?.Authority.FirstOrDefault(rr => rr.Type == DnsResourceRecordType.SOA)?.RDATA as DnsSOARecordData)?.Minimum,
                    };
                }).OrderBy(record => JsonSerializer.Serialize(record), StringComparer.Ordinal).ToArray();
            }

            async Task<object> Respond(UdpReceiveResult forwarded, JsonElement step)
            {
                var peerQuery = Read(forwarded.Buffer);
                if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                    !peerQuery.Question.Single().Equals(question))
                    throw new InvalidDataException("Zero-denial peer question differs");
                var subnet = peerQuery.GetEDnsClientSubnetOption() ??
                    throw new InvalidDataException("Zero-denial peer request omitted ECS");
                bool denial = step.GetProperty("peer_kind").GetString() == "denial";
                var peerAnswer = IPAddress.Parse(step.GetProperty("peer_answer").GetString()!);
                uint peerTtl = step.GetProperty("peer_ttl").GetUInt32();
                var response = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                    false, false, peerQuery.RecursionDesired, true, false, false,
                    denial && kind == "nxdomain" ? DnsResponseCode.NxDomain : DnsResponseCode.NoError,
                    peerQuery.Question,
                    denial ? [] : [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                        peerTtl, new DnsARecordData(peerAnswer))],
                    denial ? [new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, 0,
                        new DnsSOARecordData($"ns.{zone}", $"hostmaster.{zone}", 1, 60, 60, 600, 0))] : [],
                    udpPayloadSize: limit,
                    options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                        subnet.SourcePrefixLength, step.GetProperty("peer_scope").GetByte(), subnet.Address));
                byte[] replyBytes = Wire(response);
                await peer.SendAsync(replyBytes, forwarded.RemoteEndPoint, timeout.Token);
                return new {
                    query_hex = Hex(forwarded.Buffer), response_hex = Hex(replyBytes),
                    requester = forwarded.RemoteEndPoint.ToString(),
                };
            }
        }
        var endQuiet = Task.Delay(observationMs, timeout.Token);
        if (pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, endQuiet) == pendingPeer)
            throw new InvalidDataException("Zero-denial peer request after final read");
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
    }

    private static string Hex(byte[] data) => Convert.ToHexStringLower(data);

    private static byte[] Wire(DnsDatagram packet)
    {
        using var buffer = new MemoryStream();
        packet.WriteTo(buffer);
        return buffer.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var buffer = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(buffer);
        if (buffer.Position != buffer.Length)
            throw new InvalidDataException("Unconsumed zero-denial packet bytes");
        return packet;
    }
}
