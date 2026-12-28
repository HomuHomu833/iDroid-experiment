// SPDX-License-Identifier: GPL-3.0-or-later
import Darwin
import Foundation
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOWebSocket
import VphonedNative

if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--orientation-lock" {
    exit(idroid_orientation_helper_main(CommandLine.arguments[2]))
}

let mode = vp_native_process_mode()
if mode == 2 {
    // A scripting session, spawned by the daemon for one script or one
    // interactive session. None of the startup below belongs here; see
    // GuestScriptSession.
    exit(GuestScriptSession.run())
}

GuestProcessSpool.shared.sweepAll()

// Start iDroid's host bridges (DNS/configd + XPC dnssd, IPA/inbox/home-ready/
// orientation-lock/clipboard, CoreLocation simulation, and status-bar cellular).
idroid_dns_bridge_start()
idroid_host_bridge_start()
idroid_location_bridge_start()
idroid_cellular_bridge_start()

let daemonDir = "/private/var/idroid"
let daemonSocketPath = daemonDir + "/daemon.sock"
_ = mkdir(daemonDir, 0o755)

let group = MultiThreadedEventLoopGroup(numberOfThreads: 2)
let filePool = NIOThreadPool(numberOfThreads: 2)
filePool.start()
let fileIO = NonBlockingFileIO(threadPool: filePool)
let hub = APIEventHub()
let eventPublisher = GuestEventPublisher(hub: hub)

// Run boot-time bootstrap maintenance asynchronously off the server bind
// path so Android's control probe connects immediately and bootstrap daemons
// still load even if the control socket bind retries.
let startupQueue = DispatchQueue(label: "dev.idroid.daemon.startup", qos: .userInitiated)
startupQueue.async {
    GuestIrisinInstaller.refreshBootstrapOnStartup()
}

// Keep the HTTP/WebSocket control server isolated from the host bridges
// (DNS/configd, IPA/inbox/clipboard, location, cellular): bind failures or
// unexpected socket closes retry with backoff instead of exiting the process.
let apiServerQueue = DispatchQueue(label: "dev.idroid.daemon.api-server", qos: .userInitiated)

func startAPIServer(attempt: Int) {
    _ = eventPublisher
    _ = mkdir(daemonDir, 0o755)
    let bootstrap = ServerBootstrap(group: group)
        .serverChannelOption(ChannelOptions.backlog, value: 128)
        .childChannelInitializer { channel in
            let http = GuestHyperTextHandler(hub: hub, fileIO: fileIO)
            let upgrader = NIOWebSocketServerUpgrader(
                maxFrameSize: 1 << 20,
                shouldUpgrade: { channel, request in
                    let allowed = GuestHyperTextHandler.isLocalClient(request.headers) &&
                        (request.uri == "/v1/events" || GuestPortForwardHandler.target(from: request.uri) != nil ||
                            GuestShellSessionHandler.request(from: request.uri) != nil)
                    guard allowed else { return channel.eventLoop.makeSucceededFuture(nil) }
                    var headers = HTTPHeaders()
                    if let offered = request.headers[canonicalForm: "Sec-WebSocket-Protocol"]
                        .first(where: { $0.hasPrefix("vphone-token.") })
                    {
                        headers.add(name: "Sec-WebSocket-Protocol", value: String(offered))
                    }
                    return channel.eventLoop.makeSucceededFuture(headers)
                },
                upgradePipelineHandler: { channel, request in
                    channel.pipeline.removeHandler(http).flatMapThrowing {
                        let sync = channel.pipeline.syncOperations
                        if let target = GuestPortForwardHandler.target(from: request.uri) {
                            try sync.addHandlers([
                                NIOWebSocketFrameAggregator(
                                    minNonFinalFragmentSize: 1,
                                    maxAccumulatedFrameCount: 32,
                                    maxAccumulatedFrameSize: 1 << 20,
                                ),
                                GuestPortForwardHandler(target: target),
                            ])
                        } else if let session = GuestShellSessionHandler.request(from: request.uri) {
                            try sync.addHandlers([
                                NIOWebSocketFrameAggregator(
                                    minNonFinalFragmentSize: 1,
                                    maxAccumulatedFrameCount: 32,
                                    maxAccumulatedFrameSize: 1 << 20,
                                ),
                                GuestShellSessionHandler(request: session),
                            ])
                        } else {
                            try sync.addHandlers([
                                NIOWebSocketFrameAggregator(
                                    minNonFinalFragmentSize: 1,
                                    maxAccumulatedFrameCount: 32,
                                    maxAccumulatedFrameSize: 1 << 20,
                                ),
                                GuestWebSocketHandler(hub: hub),
                            ])
                        }
                    }
                },
            )
            return channel.pipeline.configureHTTPServerPipeline(
                withServerUpgrade: (upgraders: [upgrader], completionHandler: { _ in }),
            ).flatMap { channel.pipeline.addHandler(http) }
        }

    do {
        let server = try bootstrap
            .bind(unixDomainSocketPath: daemonSocketPath, cleanupExistingSocketFile: true)
            .wait()
        _ = chmod(daemonSocketPath, 0o660)
        try server.pipeline.addHandler(GuestAcceptErrorLogger()).wait()
        NSLog("idroid-daemon: HTTP/WebSocket API listening on %@", daemonSocketPath)
        server.closeFuture.whenComplete { result in
            NSLog("idroid-daemon: HTTP/WebSocket API listener closed (%@); restarting", String(describing: result))
            apiServerQueue.asyncAfter(deadline: .now() + 1.0) {
                startAPIServer(attempt: 1)
            }
        }
    } catch {
        let delay = min(pow(2.0, Double(min(attempt - 1, 5))), 30.0)
        NSLog("idroid-daemon: HTTP/WebSocket API bind failed (attempt %d): %@; retrying in %.0fs",
              attempt, String(describing: error), delay)
        apiServerQueue.asyncAfter(deadline: .now() + delay) {
            startAPIServer(attempt: attempt + 1)
        }
    }
}

apiServerQueue.async {
    startAPIServer(attempt: 1)
}

// Keep the main run loop alive for UIPasteboard, XPC/dispatch main-queue
// callbacks, and CoreLocation/SpringBoard notifications.
RunLoop.main.add(Timer(fire: .distantFuture, interval: 0, repeats: false) { _ in }, forMode: .default)
RunLoop.main.run()

// MARK: - Refused connections

final class GuestAcceptErrorLogger: ChannelInboundHandler, Sendable {
    typealias InboundIn = Channel

    func errorCaught(context _: ChannelHandlerContext, error: Error) {
        NSLog("idroid-daemon: connection refused during setup: %@", String(describing: error))
    }
}
