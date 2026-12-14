package enkan.system.repl.websocket;

import enkan.Env;
import enkan.system.repl.TransportContext;
import enkan.system.repl.TransportProvider;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A {@link TransportProvider} that starts a WebSocket server for browser-based REPL access.
 *
 * @author kawasima
 */
public class WebSocketTransportProvider implements TransportProvider {
    private final int port;
    private final String allowedOrigin;
    private final String token;
    private WebSocketServer wsServer;

    /**
     * Create a provider with an ephemeral (auto-assigned) port.
     */
    public WebSocketTransportProvider() {
        this(0);
    }

    /**
     * Create a loopback-only provider. Set ENKAN_REPL_WS_TOKEN to enable it
     * and REPL_WS_ORIGIN to override the default browser origin (http://localhost:3000).
     *
     * @param port the port to listen on, or 0 for ephemeral
     */
    public WebSocketTransportProvider(int port) {
        this(port, Env.getString("repl.ws.origin", "http://localhost:3000"),
                System.getenv("ENKAN_REPL_WS_TOKEN"));
    }

    WebSocketTransportProvider(int port, String allowedOrigin, String token) {
        this.port = port;
        this.allowedOrigin = allowedOrigin;
        this.token = token;
    }

    @Override
    public void start(TransportContext context) {
        Map<String, WebSocketServerTransport> wsTransports = new ConcurrentHashMap<>();
        wsServer = new WebSocketServer(port, allowedOrigin, token, (session, message) -> {
            WebSocketServerTransport t = wsTransports.computeIfAbsent(session.getId(), id -> {
                WebSocketServerTransport transport = new WebSocketServerTransport(session);
                context.registerBroadcast(id, transport);
                return transport;
            });
            context.dispatch(message, t);
        });
        wsServer.setOnDisconnect(sessionId -> {
            wsTransports.remove(sessionId);
            context.unregisterBroadcast(sessionId);
        });
        Thread wsThread = new Thread(wsServer);
        wsThread.setDaemon(true);
        wsThread.setName("enkan-repl-websocket");
        wsThread.start();
    }

    /**
     * Return the actual port the WebSocket server is bound to.
     * Only valid after {@link #start} has been called.
     */
    public int getPort() {
        return wsServer != null ? wsServer.getPort() : port;
    }

    @Override
    public void stop() {
        if (wsServer != null) {
            wsServer.stop();
        }
    }
}
