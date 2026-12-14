package enkan.system.repl.websocket;

import enkan.Env;

import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * A zero-dependency WebSocket server built on JDK ServerSocket.
 * Handles HTTP Upgrade handshake and manages client connections.
 *
 * @author kawasima
 */
public class WebSocketServer implements Runnable, Closeable {
    private static final Logger LOG = Logger.getLogger(WebSocketServer.class.getName());
    private static final String WS_MAGIC_STRING = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private static final String REPL_PROTOCOL = "enkan-repl";

    private final int port;
    private final String allowedOrigin;
    private final byte[] credential;
    private final BiConsumer<WebSocketSession, String> messageHandler;
    private final Map<String, WebSocketSession> sessions = new ConcurrentHashMap<>();
    private volatile ServerSocket serverSocket;
    private volatile boolean stopped;
    private volatile Consumer<String> onDisconnect;

    /**
     * Create a loopback listener using the WebSocket REPL token and origin configuration.
     */
    public WebSocketServer(int port, BiConsumer<WebSocketSession, String> messageHandler) {
        this(port, Env.getString("repl.ws.origin", "http://localhost:3000"),
                System.getenv("ENKAN_REPL_WS_TOKEN"), messageHandler);
    }

    WebSocketServer(int port, String allowedOrigin, String token,
                    BiConsumer<WebSocketSession, String> messageHandler) {
        this.port = port;
        this.allowedOrigin = allowedOrigin;
        this.credential = token != null && token.matches("[A-Za-z0-9_-]{43}")
                ? ("auth." + token).getBytes(StandardCharsets.UTF_8) : null;
        this.messageHandler = messageHandler;
    }

    @Override
    public void run() {
        if (credential == null) {
            LOG.warning("WebSocket REPL disabled: ENKAN_REPL_WS_TOKEN must be 32 random bytes encoded as unpadded base64url");
            return;
        }
        if (!(allowedOrigin.startsWith("http://") || allowedOrigin.startsWith("https://"))) {
            LOG.warning("WebSocket REPL disabled: REPL_WS_ORIGIN must be an HTTP or HTTPS origin");
            return;
        }
        try (ServerSocket listener = new ServerSocket(port, 0, InetAddress.getByName("127.0.0.1"))) {
            serverSocket = listener;
            LOG.info("WebSocket server listening on port " + port);

            while (!stopped) {
                Socket client;
                try {
                    client = serverSocket.accept();
                } catch (SocketException e) {
                    if (stopped) break;
                    throw e;
                }

                Thread handler = new Thread(() -> handleClient(client));
                handler.setDaemon(true);
                handler.setName("ws-client-" + client.getRemoteSocketAddress());
                handler.start();
            }
        } catch (IOException e) {
            if (!stopped) {
                LOG.log(Level.SEVERE, "WebSocket server error", e);
            }
        }
    }

    private void handleClient(Socket client) {
        WebSocketSession session = null;
        try (client) {
            // Use a single BufferedInputStream for both handshake and WebSocket frames.
            // BufferedReader must NOT be used here — it reads ahead and steals frame bytes.
            BufferedInputStream bis = new BufferedInputStream(client.getInputStream());
            BufferedOutputStream bos = new BufferedOutputStream(client.getOutputStream());

            if (!performHandshake(bis, bos)) {
                return;
            }

            session = new WebSocketSession(client, bis, bos);
            sessions.put(session.getId(), session);
            LOG.info("WebSocket client connected: " + session.getId());

            LOG.info("WebSocket session ready, waiting for messages...");
            while (!session.isClosed()) {
                String message = session.readMessage();
                if (message == null) {
                    LOG.info("WebSocket readMessage returned null");
                    break;
                }
                LOG.info("WebSocket received: " + message);
                messageHandler.accept(session, message);
            }
        } catch (EOFException e) {
            // client disconnected
        } catch (IOException e) {
            if (!stopped) {
                LOG.log(Level.FINE, "WebSocket client error", e);
            }
        } finally {
            if (session != null) {
                String sessionId = session.getId();
                sessions.remove(sessionId);
                try {
                    session.close();
                } catch (IOException ignored) {
                }
                Consumer<String> handler = onDisconnect;
                if (handler != null) {
                    handler.accept(sessionId);
                }
                LOG.info("WebSocket client disconnected: " + sessionId);
            }
        }
    }

    /**
     * Perform the HTTP Upgrade handshake.
     * Reads headers byte-by-byte from the given InputStream to avoid buffering
     * past the header boundary into WebSocket frame data.
     *
     * @return true if the handshake succeeded
     */
    private boolean performHandshake(InputStream in, OutputStream out) throws IOException {
        // Read headers line-by-line (byte-by-byte to avoid read-ahead)
        String wsKey = null;
        String origin = null;
        String protocols = null;
        String line;
        boolean firstLine = true;
        while ((line = readLine(in)) != null) {
            if (firstLine) {
                firstLine = false;
                continue; // skip request line (e.g. "GET /repl HTTP/1.1")
            }
            if (line.isEmpty()) break; // end of headers

            int colon = line.indexOf(':');
            if (colon < 1) return false;
            String value = line.substring(colon + 1).trim();
            switch (line.substring(0, colon).toLowerCase(Locale.ROOT)) {
                case "sec-websocket-key" -> wsKey = value;
                case "origin" -> {
                    if (origin != null) return false;
                    origin = value;
                }
                case "sec-websocket-protocol" -> {
                    if (protocols != null) return false;
                    protocols = value;
                }
            }
        }

        if (wsKey == null) {
            LOG.warning("WebSocket handshake failed: no Sec-WebSocket-Key header found");
            return false;
        }

        // Native clients can omit Origin, but all clients need the credential.
        if (line == null || (origin != null && !origin.equals(allowedOrigin)) || !authorized(protocols)) {
            out.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            return false;
        }

        String acceptKey = computeAcceptKey(wsKey);
        String response = "HTTP/1.1 101 Switching Protocols\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Protocol: " + REPL_PROTOCOL + "\r\n" +
                "Sec-WebSocket-Accept: " + acceptKey + "\r\n" +
                "\r\n";
        out.write(response.getBytes(StandardCharsets.UTF_8));
        out.flush();

        return true;
    }

    private boolean authorized(String protocols) {
        if (protocols == null) return false;
        String[] offered = protocols.split(",", -1);
        // Select only the fixed protocol; never echo the credential.
        return offered.length == 2 && REPL_PROTOCOL.equals(offered[0].trim())
                && MessageDigest.isEqual(credential, offered[1].trim().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Read a single line (terminated by \r\n or \n) byte-by-byte.
     */
    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                break;
            }
            if (b != '\r') {
                buf.write(b);
            }
        }
        if (b == -1 && buf.size() == 0) return null;
        return buf.toString(StandardCharsets.UTF_8);
    }

    private static String computeAcceptKey(String wsKey) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] hash = sha1.digest((wsKey + WS_MAGIC_STRING).getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-1 not available", e);
        }
    }

    /**
     * Set a callback invoked when a WebSocket client disconnects.
     *
     * @param onDisconnect receives the session ID
     */
    public void setOnDisconnect(Consumer<String> onDisconnect) {
        this.onDisconnect = onDisconnect;
    }

    /**
     * Return the actual port the server is bound to.
     * If the server was created with port 0 (ephemeral), this returns the assigned port
     * once the server is running.
     */
    public int getPort() {
        ServerSocket ss = serverSocket;
        if (ss != null && ss.isBound()) {
            return ss.getLocalPort();
        }
        return port;
    }

    public Map<String, WebSocketSession> getSessions() {
        return sessions;
    }

    public void stop() {
        stopped = true;
        // Close all active sessions
        sessions.values().forEach(session -> {
            try {
                session.close();
            } catch (IOException ignored) {
            }
        });
        sessions.clear();

        if (serverSocket != null) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
        }
    }

    @Override
    public void close() throws IOException {
        stop();
    }
}
