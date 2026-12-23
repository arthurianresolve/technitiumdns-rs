using System.Collections;
using System.Reflection;

static class WaiterInspector
{
    const BindingFlags Flags = BindingFlags.Instance | BindingFlags.NonPublic;
    static readonly FieldInfo Continuations = typeof(Task).GetField("m_continuationObject", Flags)
        ?? throw new InvalidDataException("Runtime continuation field missing");
    public sealed record Observation(string task_status, string continuation_shape, int active_when_any,
        bool each_first_task_is_root, bool each_delay_is_pending);

    public static Observation Read(Task task)
    {
        object? state = Continuations.GetValue(task);
        object?[] items;
        if (state is IList sequence) { lock(state) items = sequence.Cast<object?>().Where(v => v is not null).ToArray(); }
        else items = state is null ? [] : [state];
        if (task.IsCompleted || !ReferenceEquals(state, Continuations.GetValue(task)))
            throw new InvalidDataException("Continuation collection changed during observation");
        foreach (object? item in items)
        {
            Type type = item!.GetType();
            if (!type.IsGenericType || type.GetGenericTypeDefinition().FullName != "System.Threading.Tasks.Task+TwoTaskWhenAnyPromise`1" ||
                item is not Task promise || promise.Status != TaskStatus.WaitingForActivation ||
                !ReferenceEquals(type.GetField("_task1", Flags)!.GetValue(item), task) ||
                type.GetField("_task2", Flags)!.GetValue(item) is not Task delay || delay.IsCompleted)
                throw new InvalidDataException("Unrecognized or inactive shared-task waiter");
        }
        return new(task.Status.ToString(), state is IList ? "list" : state is null ? "empty" : "single",
                   items.Length, true, true);
    }

    public static async Task<object> CalibrateAsync()
    {
        var root = new TaskCompletionSource<int>();
        using var stop = new CancellationTokenSource();
        int zero = Read(root.Task).active_when_any;
        var first = Task.WhenAny(root.Task, Task.Delay(Timeout.Infinite, stop.Token));
        int one = Read(root.Task).active_when_any;
        var second = Task.WhenAny(root.Task, Task.Delay(100));
        int two = Read(root.Task).active_when_any;
        await second;
        int afterDeadline = Read(root.Task).active_when_any;
        root.SetResult(1);
        await first;
        stop.Cancel();
        bool completedRejected = false;
        try { Read(root.Task); } catch (InvalidDataException) { completedRejected = true; }
        var unknown = new TaskCompletionSource<int>();
        var continuation = unknown.Task.ContinueWith(_ => { });
        bool unknownRejected = false;
        try { Read(unknown.Task); } catch (InvalidDataException) { unknownRejected = true; }
        unknown.SetResult(1);
        await continuation;
        if (zero != 0 || one != 1 || two != 2 || afterDeadline != 1 || !completedRejected || !unknownRejected)
            throw new InvalidDataException("Waiter observer calibration failed");
        return new { zero, one, two, after_deadline = afterDeadline, completed_rejected = completedRejected,
                     unknown_rejected = unknownRejected };
    }
}

sealed class WaiterClients : IDisposable
{
    public System.Net.Sockets.UdpClient[] Clients { get; }
    public WaiterClients(int count, Func<System.Net.Sockets.UdpClient> create) =>
        Clients = Enumerable.Range(0, count).Select(_ => create()).ToArray();
    public void Dispose() { foreach (var client in Clients) client.Dispose(); }
}
