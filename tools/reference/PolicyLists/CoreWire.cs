using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class CoreWire
{
    public static async Task RunAsync(string scratch, string inputPath)
    {
        using var inputs = JsonDocument.Parse(File.ReadAllText(inputPath));
        var root = inputs.RootElement;
        string path = Path.Combine(scratch, "feed.txt");
        File.WriteAllText(path, root.GetProperty("feed").GetString()!);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54054);
        await using var log = new LogManager(true, scratch);
        await using var server = new DnsServer(scratch, scratch, endpoint, log, root.GetProperty("server_domain").GetString()!);
        server.DnssecValidation = false;
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = true;
        server.BlockingType = DnsServerBlockingType.NxDomain;
        server.BlockingAnswerTtl = 30;
        server.AllowTxtBlockingReport = false;
        server.UdpPayloadSize = 1232;
        var lists = server.BlockListZoneManager;
        var load = lists.GetType().GetMethod("LoadBlockLists", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await server.StartAsync(true);
        lists.BlockListUpdateIntervalHours = 0;
        lists.BlockListUrls = [new Uri(path).AbsoluteUri];
        load.Invoke(lists, []);
        using var udp = new UdpClient();
        udp.Connect(endpoint);
        using var tcp = new TcpClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        await tcp.ConnectAsync(endpoint, deadline.Token);
        using var stream = tcp.GetStream();
        foreach (var query in root.GetProperty("queries").EnumerateArray())
        {
            ushort id = query.GetProperty("id").GetUInt16();
            string name = query.GetProperty("name").GetString()!;
            var type = Enum.Parse<DnsResourceRecordType>(query.GetProperty("type").GetString()!);
            ushort udpSize = query.GetProperty("edns").GetBoolean() ? (ushort)1232 : ushort.MinValue;
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true,
                false, false, query.GetProperty("cd").GetBoolean(), DnsResponseCode.NoError,
                [new DnsQuestionRecord(name, type, DnsClass.IN)], udpPayloadSize: udpSize);
            using var payload = new MemoryStream();
            request.WriteTo(payload);
            var bytes = payload.ToArray();
            var length = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)bytes.Length));
            await stream.WriteAsync(length, deadline.Token);
            await stream.WriteAsync(bytes, deadline.Token);
            await stream.ReadExactlyAsync(length, deadline.Token);
            var tcpAnswer = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await stream.ReadExactlyAsync(tcpAnswer, deadline.Token);
            await udp.SendAsync(bytes, deadline.Token);
            var udpAnswer = await udp.ReceiveAsync(deadline.Token);
            if (!udpAnswer.RemoteEndPoint.Equals(endpoint))
                throw new InvalidDataException($"unexpected source address {udpAnswer.RemoteEndPoint}");
            Console.WriteLine(JsonSerializer.Serialize(new {
                id, query_hex = Convert.ToHexStringLower(bytes),
                udp_hex = Convert.ToHexStringLower(udpAnswer.Buffer), tcp_hex = Convert.ToHexStringLower(tcpAnswer)
            }));
        }
        await server.StopAsync();
    }
}
