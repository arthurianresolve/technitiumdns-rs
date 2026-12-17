using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcs
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool wire, bool observePeer = false)
    {
        string name = spec.GetProperty("name").GetString()!;
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        await using var log = new LogManager(true, config);
        var endpoint = new IPEndPoint(IPAddress.Loopback, wire ? 54058 : 0);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        bool special = spec.TryGetProperty("max_source", out var maxSource);
        if (special)
            server.EDnsClientSubnetIPv4PrefixLength = maxSource.GetByte();
        var cache = server.CacheZoneManager;
        cache.MinimumRecordTtl = 0;
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var peer = wire ? new UdpClient(peerEndpoint) : null;
        using var control = wire ? new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)) : null;
        using var clientSocket = wire ? new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0)) : null;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task<UdpReceiveResult>? unexpected = null;
        if (wire)
        {
            server.Recursion = DnsServerRecursion.Allow;
            server.EDnsClientSubnet = true;
            server.ForwarderRetries = 1;
            server.ForwarderTimeout = 1000;
            server.ClientTimeout = 1000;
            server.Forwarders = [new NameServerAddress(peerEndpoint)];
            await server.StartAsync(true);
            clientSocket!.Connect(endpoint);
            control!.Connect(peerEndpoint);
            byte[] marker = [0x73, 0x35, 0x65];
            await control.SendAsync(marker, timeout.Token);
            var observed = await peer!.ReceiveAsync(timeout.Token);
            if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
                !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
                throw new InvalidDataException("ECS peer observer control did not reach its socket");
            unexpected = peer.ReceiveAsync(timeout.Token).AsTask();
            if (special)
                Console.WriteLine(JsonSerializer.Serialize(new {
                    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                    culture = CultureInfo.CurrentCulture.Name, assemblies,
                    path = "DnsServer UDP/CacheZoneManager", case_id = spec.GetProperty("case").GetString(),
                    peer_observer_control = true, quiet_window_ms = 50,
                    forwarder_peer = peerEndpoint.ToString(),
                    max_source = server.EDnsClientSubnetIPv4PrefixLength,
                }));
            else
                Console.WriteLine(JsonSerializer.Serialize(new {
                    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                    culture = CultureInfo.CurrentCulture.Name, assemblies,
                    path = "DnsServer UDP/CacheZoneManager", case_id = spec.GetProperty("case").GetString(),
                    peer_observer_control = true, quiet_window_ms = 50,
                    forwarder_peer = peerEndpoint.ToString(),
                }));
        }
        else if (special)
        {
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                path = "CacheZoneManager.CacheResponse/Query", case_id = spec.GetProperty("case").GetString(),
                max_source = server.EDnsClientSubnetIPv4PrefixLength,
            }));
        }
        else
        {
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                path = "CacheZoneManager.CacheResponse/Query", case_id = spec.GetProperty("case").GetString(),
            }));
        }

        int index = 0;
        foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
        {
            cache.Flush();
            if (cache.Query(Request(0, IPAddress.Parse("198.51.100.8"), 24)) is not null)
                throw new InvalidDataException("ECS cache did not flush between scenarios");
            foreach (var entry in scenario.GetProperty("entries").EnumerateArray())
            {
                var address = IPAddress.Parse(entry.GetProperty("address").GetString()!);
                byte source = entry.GetProperty("source").GetByte();
                byte scope = entry.GetProperty("scope").GetByte();
                var answer = IPAddress.Parse(entry.GetProperty("answer").GetString()!);
                var response = new DnsDatagram((ushort)(firstId + index), true, DnsOpcode.StandardQuery,
                    false, false, true, true, false, false, DnsResponseCode.NoError, [question],
                    [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(answer))],
                    udpPayloadSize: udpLimit, options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(source, scope, address));
                cache.CacheResponse(response);
            }
            var stored = new List<DnsResourceRecord>();
            cache.ListAllRecords(name, stored);
            if (scenario.TryGetProperty("expire_answer", out var expiredAnswer))
            {
                string target = expiredAnswer.GetString()!;
                var matching = stored.Where(record => record.Type == DnsResourceRecordType.A &&
                    (record.RDATA as DnsARecordData)?.Address.ToString() == target).ToArray();
                if (matching.Length != 1)
                    throw new InvalidDataException("ECS expiry control did not select one stored A record");
                matching[0].ResetExpiry(0);
                if (!matching[0].IsExpired(false))
                    throw new InvalidDataException("ECS expiry control did not expire the stored A record");
            }
            var entries = stored.Where(record => record.Type == DnsResourceRecordType.A)
                .Select(record => new {
                    scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                    address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                    expired = record.IsExpired(false),
                }).OrderBy(record => record.scope, StringComparer.Ordinal).ToArray();
            var querySpec = scenario.GetProperty("query");
            var client = IPAddress.Parse(querySpec.GetProperty("address").GetString()!);
            byte clientSource = querySpec.GetProperty("source").GetByte();
            var request = Request((ushort)(firstId + index), client, clientSource);
            var reply = cache.Query(request);
            var selected = reply?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
            if (wire)
            {
                byte[] queryBytes = Write(request);
                await clientSocket!.SendAsync(queryBytes, timeout.Token);
                var answerTask = clientSocket.ReceiveAsync(timeout.Token).AsTask();
                UdpReceiveResult? forwarded = null;
                byte[]? forwardedResponse = null;
                bool requiredForward = scenario.TryGetProperty("forward_answer", out var forwardAnswer);
                if (requiredForward || observePeer)
                {
                    if (await Task.WhenAny(answerTask, unexpected!) == unexpected)
                    {
                        forwarded = await unexpected!;
                        var upstream = Read(forwarded.Value.Buffer);
                        if (upstream.IsResponse || upstream.Question.Count != 1 ||
                            !upstream.Question.Single().Equals(question))
                            throw new InvalidDataException("ECS forwarded query did not match the client question");
                        uint forwardTtl = requiredForward ? scenario.GetProperty("forward_ttl").GetUInt32()
                            : spec.GetProperty("fallback_ttl").GetUInt32();
                        string answerAddress = requiredForward ? forwardAnswer.GetString()!
                            : spec.GetProperty("fallback_answer").GetString()!;
                        forwardedResponse = Write(new DnsDatagram(upstream.Identifier, true,
                            DnsOpcode.StandardQuery, false, false, true, true, false, false,
                            DnsResponseCode.NoError, [question],
                            [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                                forwardTtl, new DnsARecordData(IPAddress.Parse(answerAddress)))]));
                        await peer!.SendAsync(forwardedResponse, forwarded.Value.RemoteEndPoint, timeout.Token);
                        unexpected = peer.ReceiveAsync(timeout.Token).AsTask();
                    }
                    else if (requiredForward)
                        throw new InvalidDataException("ECS expiry miss did not reach the controlled peer");
                }
                else if (await Task.WhenAny(answerTask, unexpected!) != answerTask)
                    throw new InvalidDataException("ECS lookup reached the controlled peer despite a cache entry");
                var packet = await answerTask;
                var response = Read(packet.Buffer);
                if (!packet.RemoteEndPoint.Equals(endpoint) || response.Identifier != request.Identifier ||
                    response.Question.Count != 1 || !response.Question.Single().Equals(question))
                    throw new InvalidDataException("ECS client response did not match the query");
                var wireAnswer = response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
                var quiet = Task.Delay(50, timeout.Token);
                if (unexpected!.IsCompleted || await Task.WhenAny(unexpected, quiet) != quiet)
                    throw new InvalidDataException("ECS lookup sent a peer request during the quiet window");
                var row = new Dictionary<string, object?> {
                    ["id"] = scenario.GetProperty("id").GetString(), ["query_id"] = request.Identifier,
                    ["query_address"] = client.ToString(), ["query_source"] = clientSource,
                    ["query_ecs"] = request.GetEDnsClientSubnetOption()?.ToString(),
                    ["entries"] = entries,
                    ["selected_address"] = (selected?.RDATA as DnsARecordData)?.Address.ToString(),
                    ["selected_ttl"] = selected?.TTL,
                    ["selected_scope"] = reply?.GetEDnsClientSubnetOption()?.ScopePrefixLength,
                    ["query_hex"] = Convert.ToHexStringLower(queryBytes),
                    ["response_hex"] = Convert.ToHexStringLower(packet.Buffer),
                    ["wire_address"] = (wireAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
                    ["wire_ttl"] = wireAnswer?.TTL,
                    ["wire_scope"] = response.GetEDnsClientSubnetOption()?.ScopePrefixLength,
                    ["reply_peer"] = packet.RemoteEndPoint.ToString(),
                    ["client_source_address"] = ((IPEndPoint)clientSocket.Client.LocalEndPoint!).Address.ToString(),
                    ["peer_requests"] = forwarded is null ? 0 : 1,
                };
                if (forwarded is not null)
                {
                    row["peer_query_hex"] = Convert.ToHexStringLower(forwarded.Value.Buffer);
                    row["peer_query_ecs"] = Read(forwarded.Value.Buffer).GetEDnsClientSubnetOption()?.ToString();
                    row["peer_requester"] = forwarded.Value.RemoteEndPoint.ToString();
                    row["peer_response_hex"] = Convert.ToHexStringLower(forwardedResponse!);
                }
                Console.WriteLine(JsonSerializer.Serialize(row));
            }
            else
            {
                Console.WriteLine(JsonSerializer.Serialize(new {
                    id = scenario.GetProperty("id").GetString(), query_id = request.Identifier,
                    query_address = client.ToString(), query_source = clientSource,
                    query_ecs = request.GetEDnsClientSubnetOption()?.ToString(),
                    entries, selected_address = (selected?.RDATA as DnsARecordData)?.Address.ToString(),
                    selected_ttl = selected?.TTL, selected_scope = reply?.GetEDnsClientSubnetOption()?.ScopePrefixLength,
                }));
            }
            index++;
        }
        if (wire)
            await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");

        DnsDatagram Request(ushort id, IPAddress client, byte source) => new(id, false,
            DnsOpcode.StandardQuery, false, false, true, false, false, false,
            DnsResponseCode.NoError, [question], udpPayloadSize: udpLimit,
            options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(source, 0, client));

        static byte[] Write(DnsDatagram packet)
        {
            using var stream = new MemoryStream();
            packet.WriteTo(stream);
            return stream.ToArray();
        }

        static DnsDatagram Read(byte[] data)
        {
            using var stream = new MemoryStream(data);
            var packet = DnsDatagram.ReadFrom(stream);
            if (stream.Position != stream.Length)
                throw new InvalidDataException("Unconsumed ECS DNS packet bytes");
            return packet;
        }
    }
}
