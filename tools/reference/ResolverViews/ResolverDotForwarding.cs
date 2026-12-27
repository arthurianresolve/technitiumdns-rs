using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverDotForwarding
{
    public static async Task CaptureAsync(JsonElement spec, int index, string directory, object assemblies)
    {
        var trial = spec.GetProperty("trials")[index];
        string scenario = trial.GetProperty("scenario").GetString()!;
        string host = trial.GetProperty("host").GetString()!;
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = trial.GetProperty("query_id").GetUInt16();
        int quietMs = spec.GetProperty("quiet_ms").GetInt32();
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientEndpoint = IPEndPoint.Parse(spec.GetProperty("client").GetString()!);
        var peerEndpoint = IPEndPoint.Parse(spec.GetProperty("peer").GetString()!);
        if (scenario is not ("tls-valid" or "wrong-name") || firstId == ushort.MaxValue ||
            quietMs is < 50 or > 1000 || !IPAddress.IsLoopback(peerEndpoint.Address))
            throw new InvalidDataException("Invalid outbound DoT capture fixture");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var certificate = new X509Certificate2(Path.Combine(directory, "server.pfx"), "disposable");
        using var peerStop = new CancellationTokenSource();
        using var listener = new TcpListener(peerEndpoint);
        var seen = new ConcurrentQueue<object>();
        var handshakes = new ConcurrentQueue<string>();
        var clientHellos = new ConcurrentQueue<object>();
        listener.Start();
        var peerTask = Task.Run(async () =>
        {
            while (!peerStop.IsCancellationRequested)
            {
                TcpClient connection;
                try { connection = await listener.AcceptTcpClientAsync(peerStop.Token); }
                catch (OperationCanceledException) { break; }
                using (connection)
                using (var tls = new SslStream(connection.GetStream(), false))
                {
                    try
                    {
                        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                            ServerCertificateSelectionCallback = (_, hostName) => {
                                clientHellos.Enqueue(new { server_name = hostName });
                                return certificate;
                            },
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        }, peerStop.Token);
                        handshakes.Enqueue("authenticated");
                        var lengthBytes = new byte[2];
                        await tls.ReadExactlyAsync(lengthBytes, peerStop.Token);
                        int length = (lengthBytes[0] << 8) | lengthBytes[1];
                        if (length is < 12 or > 4096)
                            throw new InvalidDataException("Unexpected DoT request length");
                        var wire = new byte[length];
                        await tls.ReadExactlyAsync(wire, peerStop.Token);
                        var request = Read(wire);
                        if (request.IsResponse || request.Question.Count != 1 || request.Question[0].Name != name)
                            throw new InvalidDataException("Unexpected DoT peer question");
                        var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 60,
                            new DnsARecordData(IPAddress.Parse("192.0.2.45")));
                        var response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery,
                            false, false, request.RecursionDesired, true, false, false,
                            DnsResponseCode.NoError, request.Question, [answer]);
                        var reply = ResolverPadding.Reply(Wire(response), trial);
                        seen.Enqueue(new { query_hex = Convert.ToHexStringLower(wire),
                            response_hex = Convert.ToHexStringLower(reply),
                            tls_protocol = tls.SslProtocol.ToString() });
                        await tls.WriteAsync(new byte[] { (byte)(reply.Length >> 8), (byte)reply.Length }, peerStop.Token);
                        await tls.WriteAsync(reply, peerStop.Token);
                        await tls.FlushAsync(peerStop.Token);
                    }
                    catch (Exception error) when (error is IOException or AuthenticationException)
                    {
                        handshakes.Enqueue("closed_before_dns");
                    }
                    catch (OperationCanceledException) when (peerStop.IsCancellationRequested)
                    {
                        break;
                    }
                }
            }
        }, peerStop.Token);

        using var client = new UdpClient(clientEndpoint);
        client.Connect(serverEndpoint);
        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1500;
        server.ClientTimeout = 4000;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "dot-forwarding-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string endpoint = $"tls://{host}:{peerEndpoint.Port} ({peerEndpoint})";
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { [$"{clientEndpoint.Address}/32"] = "one" },
            forwarders = new[] { new { name = "peer", forwarderProtocol = "Tls",
                forwarderAddresses = new[] { endpoint }, dnssecValidation = false } },
            groups = new[] { new { name = "one",
                forwardings = new[] { new { domains = new[] { name }, forwarders = new[] { "peer" } } } } },
        });
        await app.InitializeAsync(internalServer, appConfig);
        var routeObserver = new RouteObserver(app);
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });

        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var replies = new List<object>();
        var paddingCache = new List<object>();
        foreach (var (phase, queryId) in new[] { ("cold", firstId), ("warm", (ushort)(firstId + 1)) })
        {
            var request = new DnsDatagram(queryId, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: 1232);
            await client.SendAsync(Wire(request), timeout.Token);
            var packet = await client.ReceiveAsync(timeout.Token);
            var response = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Equals(serverEndpoint) || response.Identifier != queryId ||
                response.Question.Count != 1 || !response.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated outbound DoT client reply");
            var address = response.Answer.Select(record => record.RDATA).OfType<DnsARecordData>()
                .Select(data => data.Address.ToString()).SingleOrDefault();
            uint? ttl = response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A)?.TTL;
            replies.Add(new { phase, id = response.Identifier, rcode = (int)response.RCODE,
                address, ttl, ad = response.AuthenticData, cd = response.CheckingDisabled,
                ra = response.RecursionAvailable,
                ede = response.EDNS?.Options.Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
                    .Select(data => new { code = (int)data.InfoCode, text = data.ExtraText }).ToArray(),
                wire_hex = Convert.ToHexStringLower(packet.Buffer) });
            if (ResolverPadding.ObserveCache(spec))
            {
                if (trial.TryGetProperty("reply_options_hex", out _))
                    await Task.Delay(quietMs, timeout.Token);
                paddingCache.Add(ResolverPadding.Snapshot(server, name, phase, seen.Count));
            }
        }
        await Task.Delay(quietMs, timeout.Token);
        await server.StopAsync();
        peerStop.Cancel();
        listener.Stop();
        await peerTask;
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies, case_id = spec.GetProperty("case_id").GetString(),
            scenario, host, endpoint, quiet_ms = quietMs,
        }));
        Console.WriteLine(JsonSerializer.Serialize(new { routes = routeObserver.Traces.ToArray(),
            peer_requests = seen.ToArray(), peer_request_count = seen.Count,
            handshakes = handshakes.ToArray(), client_hellos = clientHellos.ToArray(), replies }));
        if (ResolverPadding.ObserveCache(spec))
            Console.WriteLine(JsonSerializer.Serialize(new { padding_cache = paddingCache }));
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
            throw new InvalidDataException("Unconsumed outbound DoT DNS wire bytes");
        return packet;
    }
}
