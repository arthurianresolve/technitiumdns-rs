using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverMultiTarget
{
    public static async Task CaptureAsync(JsonElement spec, int index, string directory, object assemblies)
    {
        var trial = spec.GetProperty("trials")[index];
        string name = spec.GetProperty("name").GetString()!;
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientEndpoint = IPEndPoint.Parse(spec.GetProperty("client").GetString()!);
        var peerEndpoints = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        int fast = trial.GetProperty("fast_peer").GetInt32();
        bool firstFails = trial.GetProperty("first_fails").GetBoolean();
        bool allFailEde = trial.TryGetProperty("all_fail_ede", out var failureFlag) && failureFlag.GetBoolean();
        if (peerEndpoints.Length != 2 || fast is < 0 or > 1 ||
            (firstFails && fast != 0) || (allFailEde && !firstFails) ||
            peerEndpoints[0].Equals(peerEndpoints[1]))
            throw new InvalidDataException("Invalid multi-target fixture");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var peer0 = new UdpClient(peerEndpoints[0]);
        using var peer1 = new UdpClient(peerEndpoints[1]);
        using var client = new UdpClient(clientEndpoint);
        client.Connect(serverEndpoint);
        UdpClient[] peers = [peer0, peer1];
        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1000;
        server.ClientTimeout = 4000;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Public, null,
            [server, "multi-target-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { [$"{clientEndpoint.Address}/32"] = "one" },
            forwarders = new[] { new {
                name = "both", forwarderProtocol = "Udp",
                forwarderAddresses = peerEndpoints.Select(peer => peer.ToString()).ToArray(),
                dnssecValidation = false,
            } },
            groups = new[] { new {
                name = "one",
                forwardings = new[] { new { domains = new[] { name }, forwarders = new[] { "both" } } },
            } },
        });
        await app.InitializeAsync(internalServer, appConfig);
        var routeObserver = new RouteObserver(app);
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });
        if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
            throw new InvalidDataException("Original server did not register the route observer");

        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        ushort id = trial.GetProperty("query_id").GetUInt16();
        var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true,
            false, false, false, DnsResponseCode.NoError, [question],
            udpPayloadSize: allFailEde ? (ushort)1232 : ushort.MinValue);
        Task<UdpReceiveResult>[] upstream = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        Task<UdpReceiveResult> clientReply = client.ReceiveAsync(timeout.Token).AsTask();
        await client.SendAsync(Wire(request), timeout.Token);
        await Task.WhenAll(upstream);
        if (clientReply.IsCompleted)
            throw new InvalidDataException("Client replied before both peers received the query");
        var route = routeObserver.Traces.Single();
        var peerQueries = new object[2];
        var peerReplies = new List<object>();
        for (int peerIndex = 0; peerIndex < 2; peerIndex++)
        {
            var packet = upstream[peerIndex].Result;
            var query = Read(packet.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException($"Wrong question at peer {peerIndex}: id={query.Identifier} question={query.Question.Single()}");
            peerQueries[peerIndex] = new {
                peer = peerEndpoints[peerIndex].ToString(), source = packet.RemoteEndPoint.ToString(),
                query_id = query.Identifier, query_hex = Convert.ToHexStringLower(packet.Buffer),
            };
        }

        if (firstFails)
        {
            await Reply(0, DnsResponseCode.ServerFailure, allFailEde ? 22 : null);
            await Task.Delay(50, timeout.Token);
            if (clientReply.IsCompleted)
                throw new InvalidDataException("First failed peer ended the client request");
            await Reply(1, allFailEde ? DnsResponseCode.Refused : DnsResponseCode.NoError,
                allFailEde ? 23 : null);
        }
        else
        {
            await Reply(fast, DnsResponseCode.NoError);
        }
        var clientPacket = await clientReply;
        var response = Read(clientPacket.Buffer);
        int winner = firstFails ? 1 : fast;
        string? address = (response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A)?.RDATA
            as DnsARecordData)?.Address.ToString();
        if (!clientPacket.RemoteEndPoint.Equals(serverEndpoint) || response.Identifier != id ||
            (!allFailEde && (response.RCODE != DnsResponseCode.NoError || address != $"192.0.2.{winner + 11}")) ||
            !response.Question.Single().Equals(question))
            throw new InvalidDataException("Unexpected multi-target client response");
        await server.StopAsync();
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_id = trial.GetProperty("case_id").GetString(),
            scenario = trial.GetProperty("scenario").GetString(),
            first_fails = firstFails, fast_peer = fast, all_fail_ede = allFailEde,
            both_peers_held = true,
            route, peer_queries = peerQueries, peer_replies = peerReplies,
            client_response = new { rcode = (int)response.RCODE, address,
                ttl = response.Answer.SingleOrDefault()?.TTL,
                ede = response.EDNS?.Options.Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
                    .Select(error => new { code = (int)error.InfoCode, text = error.ExtraText ?? "" }).ToArray() ?? [],
                response_hex = Convert.ToHexStringLower(clientPacket.Buffer) },
        }));

        async Task Reply(int peerIndex, DnsResponseCode code, int? edeCode = null)
        {
            var packet = upstream[peerIndex].Result;
            var query = Read(packet.Buffer);
            var answer = code == DnsResponseCode.NoError
                ? new[] { new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 60,
                    new DnsARecordData(IPAddress.Parse($"192.0.2.{peerIndex + 11}"))) }
                : null;
            var reply = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery, false,
                false, true, true, false, false, code, query.Question, answer,
                udpPayloadSize: edeCode is null ? ushort.MinValue : (ushort)1232,
                options: edeCode is null ? null : [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR,
                    new EDnsExtendedDnsErrorOptionData((EDnsExtendedDnsErrorCode)edeCode.Value,
                        $"peer-{peerIndex}"))]);
            byte[] wire = Wire(reply);
            await peers[peerIndex].SendAsync(wire, packet.RemoteEndPoint, timeout.Token);
            peerReplies.Add(new { peer = peerEndpoints[peerIndex].ToString(), rcode = (int)code,
                response_hex = Convert.ToHexStringLower(wire) });
        }
    }

    static byte[] Wire(DnsDatagram packet)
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
            throw new InvalidDataException("Unconsumed multi-target DNS packet bytes");
        return packet;
    }
}
