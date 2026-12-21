using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsUnsolicitedTcp
{
    private sealed record PeerRow(string query_hex, string response_hex, string requester, bool scoped);

    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool tls = false, bool clientEcs = false)
    {
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var ecsAddress = IPAddress.Parse(spec.GetProperty("ecs_address").GetString()!);
        byte ecsSource = spec.GetProperty("ecs_source").GetByte();
        byte ecsScope = spec.GetProperty("ecs_scope").GetByte();
        var clientAddresses = clientEcs ? spec.GetProperty("client_addresses").EnumerateArray()
            .Select(item => IPAddress.Parse(item.GetString()!)).ToArray() : [];
        var scopedAnswer = IPAddress.Parse(spec.GetProperty("scoped_answer").GetString()!);
        var plainAnswer = IPAddress.Parse(spec.GetProperty("plain_answer").GetString()!);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var certificate = tls
            ? new X509Certificate2(Path.Combine(config, "server.pfx"), "disposable")
            : null;
        var listener = new TcpListener(peerEndpoint);
        listener.Start();
        using var control = new TcpClient(AddressFamily.InterNetwork);
        await control.ConnectAsync(peerEndpoint);
        using var observed = await listener.AcceptTcpClientAsync();
        byte[] marker = [0x73, 0x35, 0x74];
        await control.GetStream().WriteAsync(marker);
        byte[] receivedMarker = new byte[marker.Length];
        await observed.GetStream().ReadExactlyAsync(receivedMarker);
        if (!receivedMarker.AsSpan().SequenceEqual(marker) ||
            !observed.Client.RemoteEndPoint!.Equals(control.Client.LocalEndPoint))
            throw new InvalidDataException($"TCP unsolicited ECS peer observer control failed: " +
                $"marker={Convert.ToHexString(receivedMarker)} remote={observed.Client.RemoteEndPoint} " +
                $"local={control.Client.LocalEndPoint}");

        using var firstClient = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
        using var secondClient = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.32"), 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var stopPeer = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        firstClient.Connect(endpoint);
        secondClient.Connect(endpoint);
        var peers = new ConcurrentQueue<PeerRow>();
        var errors = new ConcurrentQueue<Exception>();
        var tlsNames = new ConcurrentQueue<string>();
        var handlers = new List<Task>();
        int peerRequests = 0;
        int tlsHandshakes = 0;
        var acceptTask = AcceptAsync();

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = clientEcs;
        if (clientEcs)
            server.EDnsClientSubnetIPv4PrefixLength = ecsSource;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = server.ClientTimeout = 1000;
        server.UdpPayloadSize = limit;
        server.Forwarders = [tls
            ? new NameServerAddress("localhost", peerEndpoint, DnsTransportProtocol.Tls)
            : new NameServerAddress(peerEndpoint, DnsTransportProtocol.Tcp)];
        await server.StartAsync(true);

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = tls ? "DnsServer UDP/DoT Forwarder" : "DnsServer UDP/TCP Forwarder",
            case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true, ecs_enabled = server.EDnsClientSubnet,
            forwarder_peer = peerEndpoint.ToString(), observation_ms = observationMs,
        }));

        var rows = new List<object>();
        UdpClient[] clients = [firstClient, clientEcs ? firstClient : secondClient];
        for (int index = 0; index < clients.Length; index++)
        {
            ushort id = checked((ushort)(firstId + index));
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
                true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: limit, options: clientEcs
                    ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(32, 0, clientAddresses[index])
                    : null);
            byte[] queryBytes = Wire(request);
            await clients[index].SendAsync(queryBytes, timeout.Token);
            var response = await clients[index].ReceiveAsync(timeout.Token);
            var parsed = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || !parsed.IsResponse ||
                parsed.Identifier != id || parsed.Question.Count != 1 ||
                !parsed.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated TCP unsolicited ECS client reply");
            var rowPeers = new List<PeerRow>();
            while (peers.TryDequeue(out var peer))
                rowPeers.Add(peer);
            rows.Add(new {
                id, client = clients[index].Client.LocalEndPoint!.ToString(),
                query_hex = Convert.ToHexStringLower(queryBytes),
                response_hex = Convert.ToHexStringLower(response.Buffer),
                peer_requests = rowPeers.Count, peers = rowPeers,
            });
        }
        await Task.Delay(observationMs, timeout.Token);
        if (!peers.IsEmpty)
            throw new InvalidDataException("TCP unsolicited ECS peer request arrived after lookup");
        var cacheQuery = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false,
            false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: limit, options: clientEcs
                ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(32, 0, clientAddresses[^1])
                : null);
        var cached = server.CacheZoneManager.Query(cacheQuery);
        var cachedAnswer = cached?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
        var cachedEcs = cached?.GetEDnsClientSubnetOption();
        await server.StopAsync();
        stopPeer.Cancel();
        listener.Stop();
        await acceptTask;
        await Task.WhenAll(handlers);
        if (errors.TryDequeue(out var error))
            throw new InvalidDataException("TCP unsolicited ECS peer failed", error);
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
            assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        var observation = new {
            @case = spec.GetProperty("case").GetString(), rows, peer_requests = peerRequests,
            cache_lookup = new {
                address = (cachedAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
                ttl = cachedAnswer?.TTL,
                ecs_source = cachedEcs?.SourcePrefixLength,
                ecs_scope = cachedEcs?.ScopePrefixLength,
            },
        };
        if (tls)
            Console.WriteLine(JsonSerializer.Serialize(new {
                observation.@case, observation.rows, observation.peer_requests,
                observation.cache_lookup, tls_handshakes = tlsHandshakes,
                tls_names = tlsNames.ToArray(),
            }));
        else
            Console.WriteLine(JsonSerializer.Serialize(observation));

        async Task AcceptAsync()
        {
            try
            {
                while (!stopPeer.IsCancellationRequested)
                {
                    var client = await listener.AcceptTcpClientAsync(stopPeer.Token);
                    handlers.Add(HandleAsync(client));
                }
            }
            catch (OperationCanceledException) when (stopPeer.IsCancellationRequested) { }
            catch (SocketException) when (stopPeer.IsCancellationRequested) { }
        }

        async Task HandleAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    using Stream stream = tls
                        ? new SslStream(client.GetStream(), false)
                        : client.GetStream();
                    if (stream is SslStream secure)
                        await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                            ServerCertificateSelectionCallback = (_, hostName) => {
                                tlsNames.Enqueue(hostName ?? "");
                                return certificate;
                            },
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        }, stopPeer.Token);
                    if (stream is SslStream)
                        Interlocked.Increment(ref tlsHandshakes);
                    while (!stopPeer.IsCancellationRequested)
                    {
                        byte[] header = new byte[2];
                        await stream.ReadExactlyAsync(header, stopPeer.Token);
                        int size = BinaryPrimitives.ReadUInt16BigEndian(header);
                        if (size == 0)
                            throw new InvalidDataException("Empty TCP unsolicited ECS peer query");
                        byte[] data = new byte[size];
                        await stream.ReadExactlyAsync(data, stopPeer.Token);
                        var peerQuery = Read(data);
                        if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                            !peerQuery.Question.Single().Equals(question))
                            throw new InvalidDataException("TCP unsolicited ECS forwarded question differs");
                        bool scoped = Interlocked.Increment(ref peerRequests) == 1;
                        if (peerRequests > 8)
                            throw new InvalidDataException("Unbounded TCP unsolicited ECS peer retries");
                        var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                            false, false, peerQuery.RecursionDesired, true, false, false,
                            DnsResponseCode.NoError, peerQuery.Question,
                            [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                                new DnsARecordData(scoped ? scopedAnswer : plainAnswer))],
                            udpPayloadSize: limit,
                            options: scoped ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                                ecsSource, ecsScope, ecsAddress) : null);
                        byte[] answer = Wire(reply);
                        byte[] frame = new byte[answer.Length + 2];
                        BinaryPrimitives.WriteUInt16BigEndian(frame, checked((ushort)answer.Length));
                        answer.CopyTo(frame, 2);
                        peers.Enqueue(new PeerRow(Convert.ToHexStringLower(data),
                            Convert.ToHexStringLower(answer), client.Client.RemoteEndPoint!.ToString()!, scoped));
                        await stream.WriteAsync(frame, stopPeer.Token);
                    }
                }
                catch (OperationCanceledException) when (stopPeer.IsCancellationRequested) { }
                catch (EndOfStreamException) { }
                catch (IOException) when (stopPeer.IsCancellationRequested) { }
                catch (Exception error) { errors.Enqueue(error); }
            }
        }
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
            throw new InvalidDataException("Unconsumed TCP unsolicited ECS packet bytes");
        return packet;
    }
}
