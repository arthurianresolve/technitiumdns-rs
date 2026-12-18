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

internal static class ResolverMultiEcsMixedIo
{
    public static async Task CaptureAsync(JsonElement spec, string directory, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        int holdMs = spec.GetProperty("hold_ms").GetInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var tcpEndpoint = IPEndPoint.Parse(spec.GetProperty("tcp_peer").GetString()!);
        var udpEndpoint = IPEndPoint.Parse(spec.GetProperty("udp_peer").GetString()!);
        var clientAddresses = spec.GetProperty("clients").EnumerateArray()
            .Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
        if (clientAddresses.Length != 2 || clientAddresses[0].Equals(clientAddresses[1]) ||
            !IPAddress.IsLoopback(tcpEndpoint.Address) || !IPAddress.IsLoopback(udpEndpoint.Address) ||
            firstId == ushort.MaxValue || holdMs is < 50 or > 1000 || observationMs is < 50 or > 1000)
            throw new InvalidDataException("Invalid mixed-I/O unsolicited ECS fixture");
        var ecsAddress = IPAddress.Parse(spec.GetProperty("ecs_address").GetString()!);
        byte ecsSource = spec.GetProperty("ecs_source").GetByte();
        byte ecsScope = spec.GetProperty("ecs_scope").GetByte();
        var scopedAnswer = IPAddress.Parse(spec.GetProperty("scoped_answer").GetString()!);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var tcpPeer = new TcpListener(tcpEndpoint);
        using var udpPeer = new UdpClient(udpEndpoint);
        using var client0 = new UdpClient(new IPEndPoint(clientAddresses[0], 0));
        using var client1 = new UdpClient(new IPEndPoint(clientAddresses[1], 0));
        using var tcpControl = new TcpClient(AddressFamily.InterNetwork);
        using var udpControl = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        tcpPeer.Start();
        await tcpControl.ConnectAsync(tcpEndpoint, timeout.Token);
        using (var observed = await tcpPeer.AcceptTcpClientAsync(timeout.Token))
        {
            if (!observed.Client.RemoteEndPoint!.Equals(tcpControl.Client.LocalEndPoint))
                throw new InvalidDataException("Mixed-I/O TCP peer observer control failed");
        }
        byte[] marker = [0x73, 0x35, 0x83];
        await udpControl.SendAsync(marker, udpEndpoint, timeout.Token);
        var controlPacket = await udpPeer.ReceiveAsync(timeout.Token);
        if (!controlPacket.Buffer.AsSpan().SequenceEqual(marker) ||
            !controlPacket.RemoteEndPoint.Equals(udpControl.Client.LocalEndPoint))
            throw new InvalidDataException("Mixed-I/O UDP peer observer control failed");
        client0.Connect(serverEndpoint);
        client1.Connect(serverEndpoint);

        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1000;
        server.ClientTimeout = 4000;
        server.UdpPayloadSize = limit;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Public, null,
            [server, "multi-ecs-mixed-io-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { ["127.0.0.0/8"] = "one" },
            forwarders = new[] {
                new { name = "tcp", forwarderProtocol = "Tcp",
                    forwarderAddresses = new[] { tcpEndpoint.ToString() }, dnssecValidation = false },
                new { name = "udp", forwarderProtocol = "Udp",
                    forwarderAddresses = new[] { udpEndpoint.ToString() }, dnssecValidation = false },
            },
            groups = new[] { new { name = "one", forwardings = new[] {
                new { domains = new[] { name }, forwarders = new[] { "tcp", "udp" } },
            } } },
        });
        await app.InitializeAsync(internalServer, appConfig);
        var routeObserver = new RouteObserver(app);
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });
        if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
            throw new InvalidDataException("Original server did not register the route observer");

        var firstRequest = Request(firstId);
        var firstReply = client0.ReceiveAsync(timeout.Token).AsTask();
        var firstUdp = udpPeer.ReceiveAsync(timeout.Token).AsTask();
        var firstTcp = tcpPeer.AcceptTcpClientAsync(timeout.Token).AsTask();
        await client0.SendAsync(Wire(firstRequest), timeout.Token);
        var udpPacket = await firstUdp;
        using var tcpConnection = await firstTcp;
        using var tcpStream = tcpConnection.GetStream();
        byte[] length = new byte[2];
        await tcpStream.ReadExactlyAsync(length, timeout.Token);
        int tcpLength = (length[0] << 8) | length[1];
        if (tcpLength is < 12 or > 4096)
            throw new InvalidDataException("Mixed-I/O TCP query length differs");
        byte[] tcpBytes = new byte[tcpLength];
        await tcpStream.ReadExactlyAsync(tcpBytes, timeout.Token);
        var tcpQuery = Read(tcpBytes);
        var udpQuery = Read(udpPacket.Buffer);
        if (tcpQuery.IsResponse || udpQuery.IsResponse ||
            tcpQuery.Question.Count != 1 || udpQuery.Question.Count != 1 ||
            !tcpQuery.Question.Single().Equals(question) || !udpQuery.Question.Single().Equals(question) ||
            firstReply.IsCompleted)
            throw new InvalidDataException("Mixed-I/O forwarded question or pre-peer reply differs");
        string tcpRequester = tcpConnection.Client.RemoteEndPoint!.ToString()!;
        tcpConnection.Client.LingerState = new LingerOption(true, 0);
        tcpConnection.Close();
        await Task.Delay(holdMs, timeout.Token);
        bool answeredBeforeUdp = firstReply.IsCompleted;
        var scopedResponse = Reply(udpQuery, true);
        await udpPeer.SendAsync(Wire(scopedResponse), udpPacket.RemoteEndPoint, timeout.Token);
        var firstReceived = await firstReply;

        var warmRequest = Request(checked((ushort)(firstId + 1)));
        var warmReply = client1.ReceiveAsync(timeout.Token).AsTask();
        var warmUdp = udpPeer.ReceiveAsync(timeout.Token).AsTask();
        var warmTcp = tcpPeer.AcceptTcpClientAsync(timeout.Token).AsTask();
        await client1.SendAsync(Wire(warmRequest), timeout.Token);
        var firstWarmEvent = await Task.WhenAny(warmReply, warmUdp, warmTcp);
        if (firstWarmEvent != warmReply)
            throw new InvalidDataException("Mixed-I/O warm lookup reached a peer");
        var warmReceived = await warmReply;
        var quiet = Task.Delay(observationMs, timeout.Token);
        if (await Task.WhenAny(warmUdp, warmTcp, quiet) != quiet)
            throw new InvalidDataException("Mixed-I/O peer request arrived after warm lookup");
        var cached = server.CacheZoneManager.Query(Request(0));
        var cachedAnswer = cached?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
        var cachedEcs = cached?.GetEDnsClientSubnetOption();
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
            assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/AdvancedForwarding mixed TCP failure and UDP ECS",
            case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true, ecs_enabled = server.EDnsClientSubnet,
            route_traces = routeObserver.Traces.ToArray(),
            hold_ms = holdMs, answered_before_udp = answeredBeforeUdp,
            observation_ms = observationMs,
            first = new { client = client0.Client.LocalEndPoint!.ToString(), id = firstId,
                query_hex = Convert.ToHexStringLower(Wire(firstRequest)),
                response_hex = Convert.ToHexStringLower(firstReceived.Buffer) },
            warm = new { client = client1.Client.LocalEndPoint!.ToString(), id = warmRequest.Identifier,
                query_hex = Convert.ToHexStringLower(Wire(warmRequest)),
                response_hex = Convert.ToHexStringLower(warmReceived.Buffer) },
            first_tcp = new { peer = tcpEndpoint.ToString(),
                requester = tcpRequester,
                query_hex = Convert.ToHexStringLower(tcpBytes), failure = "reset_after_query" },
            first_udp = new { peer = udpEndpoint.ToString(), requester = udpPacket.RemoteEndPoint.ToString(),
                query_hex = Convert.ToHexStringLower(udpPacket.Buffer),
                response_hex = Convert.ToHexStringLower(Wire(scopedResponse)) },
            cache_lookup = new { address = (cachedAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
                ttl = cachedAnswer?.TTL, ecs_source = cachedEcs?.SourcePrefixLength,
                ecs_scope = cachedEcs?.ScopePrefixLength },
        }));

        DnsDatagram Request(ushort id) => new(id, false, DnsOpcode.StandardQuery, false,
            false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: limit);
        DnsDatagram Reply(DnsDatagram query, bool scoped) => new(query.Identifier, true,
            DnsOpcode.StandardQuery, false, false, query.RecursionDesired, true, false, false,
            DnsResponseCode.NoError, query.Question,
            [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(scopedAnswer))], udpPayloadSize: limit,
            options: scoped ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                ecsSource, ecsScope, ecsAddress) : null);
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
            throw new InvalidDataException("Unconsumed mixed-I/O packet bytes");
        return packet;
    }
}
