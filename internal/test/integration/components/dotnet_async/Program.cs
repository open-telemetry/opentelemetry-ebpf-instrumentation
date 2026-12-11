// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using System.Text.Json;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Server.Kestrel.Core;

using var key = RSA.Create(2048);
var certificateRequest = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
using var certificate = certificateRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Any, 5081, listen => listen.Protocols = HttpProtocols.Http1);
    options.Listen(IPAddress.Any, 5082, listen => listen.Protocols = HttpProtocols.Http2);
    options.Listen(IPAddress.Any, 5441, listen =>
    {
        listen.Protocols = HttpProtocols.Http1;
        listen.UseHttps(certificate);
    });
    options.Listen(IPAddress.Any, 5442, listen =>
    {
        listen.Protocols = HttpProtocols.Http2;
        listen.UseHttps(certificate);
    });
});
builder.Services.AddHttpClient("normal").ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
});
builder.Services.AddHttpClient("noheaders").ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
    ActivityHeadersPropagator = DistributedContextPropagator.CreateNoOutputPropagator()
});
#if NET8_0_OR_GREATER
builder.Services.AddGrpc();
#endif
var app = builder.Build();
#if NET8_0_OR_GREATER
app.MapGrpcService<Echo>();
#endif
string grpcTarget = Environment.GetEnvironmentVariable("GRPC_DOWNSTREAM") ?? "localhost";
using var clearGrpc = GrpcChannel.ForAddress("http://" + grpcTarget + ":5082", new GrpcChannelOptions
{
    HttpHandler = new Http2Handler { InnerHandler = new SocketsHttpHandler() }
});
using var secureGrpc = GrpcChannel.ForAddress("https://" + grpcTarget + ":5442", new GrpcChannelOptions
{
    HttpHandler = new SocketsHttpHandler
    {
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
    }
});
app.MapGet("/health", () => Results.Ok());
var workQueue = Channel.CreateUnbounded<Func<Task>>();
_ = Task.Run(async () =>
{
    await foreach (var work in workQueue.Reader.ReadAllAsync())
    {
        await work();
    }
});
var rawServer = new TcpListener(IPAddress.Loopback, 5099);
rawServer.Start();
_ = Task.Run(async () =>
{
    while (true)
    {
        var connection = await rawServer.AcceptTcpClientAsync();
        _ = Task.Run(async () =>
        {
            using (connection)
            {
                var bytes = new byte[1024];
                await connection.GetStream().ReadAsync(bytes.AsMemory(), CancellationToken.None);
                await connection.GetStream().WriteAsync("+OK\r\n"u8.ToArray().AsMemory(), CancellationToken.None);
            }
        });
    }
});
app.MapGet("/sink", (HttpRequest request) => Results.Json(new
{
    header = request.Headers["traceparent"].ToString(),
    protocol = request.Protocol,
    trace = Activity.Current?.TraceId.ToString(),
    span = Activity.Current?.SpanId.ToString(),
    parent = Activity.Current?.ParentSpanId.ToString()
}));
app.MapGet("/work", async (HttpRequest request, IHttpClientFactory factory) =>
{
    string id = request.Query["case"].ToString();
    string transport = request.Query["transport"].ToString();
    string handoff = request.Query["handoff"].ToString();
    var server = Activity.Current;
    int before = Environment.CurrentManagedThreadId;
    string? outgoing = null;
    string? operationTrace = null, operationSpan = null;
    int operationThread = 0;
    void LogContext(string phase)
    {
        if (id.StartsWith("logs-"))
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                caseId = id,
                phase,
                expectedTrace = Activity.Current?.TraceId.ToString(),
                expectedSpan = Activity.Current?.SpanId.ToString()
            }));
        }
    }
    async Task Operation()
    {
        await Task.Delay(40);
        operationTrace = Activity.Current?.TraceId.ToString();
        operationSpan = Activity.Current?.SpanId.ToString();
        operationThread = Environment.CurrentManagedThreadId;
        LogContext("before");
        if (transport == "redis")
        {
            using var socket = new TcpClient();
            await socket.ConnectAsync(IPAddress.Loopback, 5099);
            await socket.GetStream().WriteAsync(Encoding.ASCII.GetBytes("*2\r\n$4\r\nECHO\r\n$" + id.Length + "\r\n" + id + "\r\n").AsMemory(), CancellationToken.None);
            var ack = new byte[5];
            await socket.GetStream().ReadAsync(ack.AsMemory(), CancellationToken.None);
            outgoing = "redis";
            LogContext("after");
            return;
        }
        if (transport is "grpc" or "grpctls")
        {
            var invoker = (transport == "grpctls" ? secureGrpc : clearGrpc).CreateCallInvoker();
            using var call = invoker.AsyncUnaryCall(Echo.Method, null, new CallOptions(), id);
            try
            {
                outgoing = await call.ResponseAsync;
            }
            catch (RpcException error) when (id.StartsWith("grpc-error"))
            {
                outgoing = error.StatusCode.ToString();
            }
            return;
        }
        string target = transport switch
        {
            "h2c" => "http://127.0.0.1:5082",
            "h1tls" => "https://localhost:5441",
            "h2tls" => "https://localhost:5442",
            _ => "http://127.0.0.1:5081"
        };
        using var message = new HttpRequestMessage(HttpMethod.Get, target + "/sink?case=" + id);
        message.Version = transport.StartsWith("h2") ? HttpVersion.Version20 : HttpVersion.Version11;
        message.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        using var response = await factory.CreateClient(id.StartsWith("noheaders") ? "noheaders" : "normal").SendAsync(message);
        outgoing = await response.Content.ReadAsStringAsync();
        LogContext("after");
    }
    if (handoff == "taskrun")
    {
        await Task.Run(Operation);
    }
    else if (handoff == "suppress")
    {
        Task operation;
        using (ExecutionContext.SuppressFlow())
        {
            operation = Task.Run(Operation);
        }
        await operation;
    }
    else if (handoff == "channel")
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await workQueue.Writer.WriteAsync(async () =>
        {
            try
            {
                await Operation();
                completion.SetResult();
            }
            catch (Exception error)
            {
                completion.SetException(error);
            }
        });
        await completion.Task;
    }
    else
    {
        await Operation();
    }
    return Results.Json(new
    {
        id,
        transport,
        handoff,
        before,
        after = operationThread,
        trace = server?.TraceId.ToString(),
        span = server?.SpanId.ToString(),
        parent = server?.ParentSpanId.ToString(),
        operationTrace,
        operationSpan,
        outgoing
    });
});
await app.StartAsync();
Console.WriteLine("READY " + Environment.Version);
await app.WaitForShutdownAsync();

[BindServiceMethod(typeof(Echo), nameof(BindService))]
public class Echo
{
    private static readonly Marshaller<string> Codec = Marshallers.Create(Encoding.UTF8.GetBytes, Encoding.UTF8.GetString);
    public static readonly Method<string, string> Method = new(MethodType.Unary, "probe.Echo", "Call", Codec, Codec);

    public virtual Task<string> Call(string id, ServerCallContext context)
    {
        if (id.StartsWith("grpc-error"))
        {
            throw new RpcException(new Status(StatusCode.PermissionDenied, "test failure"));
        }
        return Task.FromResult(JsonSerializer.Serialize(new
        {
            id,
            trace = Activity.Current?.TraceId.ToString(),
            span = Activity.Current?.SpanId.ToString(),
            header = context.RequestHeaders.GetValue("traceparent")
        }));
    }

    public static void BindService(ServiceBinderBase binder, Echo? service) =>
        binder.AddMethod(Method, service is null ? null : service.Call);
}

public class Http2Handler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // The netstandard gRPC client asset otherwise permits HTTP/1.1 fallback.
        request.Version = HttpVersion.Version20;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        return base.SendAsync(request, cancellationToken);
    }
}
