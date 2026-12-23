using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

sealed class DeadlineClient : IDisposable
{
    readonly UdpClient? udp;
    readonly TcpClient? tcp;
    readonly IPEndPoint listener;
    DeadlineClient(UdpClient? udp, TcpClient? tcp, IPEndPoint listener)
    {
        this.udp = udp; this.tcp = tcp; this.listener = listener;
    }
    public static async Task<DeadlineClient> OpenAsync(string protocol, string source, IPEndPoint listener, CancellationToken token)
    {
        var local = new IPEndPoint(IPAddress.Parse(source), 0);
        if (protocol == "udp")
        {
            var client = new UdpClient(local);
            client.Connect(listener);
            return new(client, null, listener);
        }
        if (protocol != "tcp") throw new InvalidDataException("Unknown deadline client transport");
        var stream = new TcpClient(local);
        try { await stream.ConnectAsync(listener, token); return new(null, stream, listener); }
        catch { stream.Dispose(); throw; }
    }
    public object Witness()
    {
        var socket = udp?.Client ?? tcp!.Client;
        if (!socket.RemoteEndPoint!.Equals(listener)) throw new InvalidDataException("Deadline client endpoint differs");
        return new { socket_type = socket.SocketType.ToString(), protocol = socket.ProtocolType.ToString(),
                     source = ((IPEndPoint)socket.LocalEndPoint!).Address.ToString(),
                     destination = ((IPEndPoint)socket.RemoteEndPoint!).Address.ToString() };
    }
    public async Task SendAsync(byte[] wire, CancellationToken token)
    {
        if (udp is not null) { await udp.SendAsync(wire, token); return; }
        byte[] frame = new byte[wire.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(frame, checked((ushort)wire.Length));
        wire.CopyTo(frame, 2);
        await tcp!.GetStream().WriteAsync(frame, token);
    }
    public async Task<byte[]> ReceiveAsync(CancellationToken token)
    {
        if (udp is not null)
        {
            var packet = await udp.ReceiveAsync(token);
            if (!packet.RemoteEndPoint.Equals(listener)) throw new InvalidDataException("Deadline UDP source differs");
            return packet.Buffer;
        }
        byte[] prefix = new byte[2];
        await tcp!.GetStream().ReadExactlyAsync(prefix, token);
        int length = BinaryPrimitives.ReadUInt16BigEndian(prefix);
        if (length < 12) throw new InvalidDataException("Deadline DNS frame is short");
        byte[] wire = new byte[length];
        await tcp.GetStream().ReadExactlyAsync(wire, token);
        return wire;
    }
    public void Dispose() { udp?.Dispose(); tcp?.Dispose(); }
}
