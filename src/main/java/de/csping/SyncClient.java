package de.csping;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import net.minecraft.client.Minecraft;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Client-zu-Client-Sync ueber einen WebSocket-Relay (siehe relay/server.js).
 * Nachrichten sind mit AES-GCM verschluesselt; der Schluessel wird aus dem Raum-Code abgeleitet.
 * Ohne aktiven Sync passiert nichts -> reiner Lokalbetrieb.
 */
public final class SyncClient {
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private static final ScheduledExecutorService EXEC = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "csping-sync");
        t.setDaemon(true);
        return t;
    });
    private static final SecureRandom RANDOM = new SecureRandom();

    private static volatile WebSocket socket;
    private static volatile String activeKey = "";
    private static volatile String status = "off";
    private static volatile String lastError = "";
    private static volatile boolean connecting;
    private static volatile SecretKeySpec aesKey;
    private static volatile boolean ntfyMode;
    private static volatile String ntfyUrl = "";
    public static volatile int sent;
    public static volatile int received;

    private SyncClient() {}

    public static void init() {
        EXEC.scheduleWithFixedDelay(SyncClient::safeMaintain, 1, 5, TimeUnit.SECONDS);
    }

    /** Sofort Einstellungen pruefen / neu verbinden. */
    public static void poke() {
        EXEC.execute(SyncClient::safeMaintain);
    }

    public static String status() {
        return status;
    }

    public static String lastError() {
        return lastError;
    }

    public static String randomRoomCode() {
        String chars = "abcdefghijkmnpqrstuvwxyz23456789";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 16; i++) sb.append(chars.charAt(RANDOM.nextInt(chars.length())));
        return sb.toString();
    }

    private static void safeMaintain() {
        try {
            maintain();
        } catch (Throwable t) {
            status = "error";
            lastError = String.valueOf(t.getMessage());
        }
    }

    private static void maintain() throws Exception {
        CsPingConfig c = CsPingConfig.get();
        String room = c.roomCode.trim();
        String url = c.relayUrl.trim();
        if (!c.syncEnabled || room.isEmpty() || url.isEmpty()) {
            closeSocket();
            connecting = false;
            activeKey = "";
            status = c.syncEnabled ? "noroom" : "off";
            return;
        }
        String key = url + "|" + room;
        WebSocket ws = socket;
        if (ws != null && key.equals(activeKey) && !ws.isInputClosed() && !ws.isOutputClosed()) {
            ws.sendPing(ByteBuffer.allocate(0));
            return;
        }
        if (connecting && key.equals(activeKey)) return;
        closeSocket();
        connect(url, room, key);
    }

    private static void connect(String url, String room, String key) throws Exception {
        activeKey = key;
        connecting = true;
        status = "connecting";
        aesKey = new SecretKeySpec(sha256(("csping-key-v1:" + room).getBytes(StandardCharsets.UTF_8)), "AES");
        String roomId = hex(sha256(("csping-room-v1:" + room).getBytes(StandardCharsets.UTF_8)));
        boolean customRelay = url.regionMatches(true, 0, "ws://", 0, 5) || url.regionMatches(true, 0, "wss://", 0, 6);
        URI uri;
        if (customRelay) {
            ntfyMode = false;
            uri = URI.create(url);
        } else {
            // Zero-Setup: oeffentlicher ntfy-Dienst (z.B. ntfy.sh) als Nachrichtenbus, Topic = Hash des Raum-Codes
            ntfyMode = true;
            String host = url.replaceFirst("(?i)^(https?|ntfy|wss?)://", "").replaceAll("/+$", "");
            String topic = "csping" + roomId.substring(0, 48);
            ntfyUrl = "https://" + host + "/" + topic;
            uri = URI.create("wss://" + host + "/" + topic + "/ws");
        }
        HTTP.newWebSocketBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .buildAsync(uri, new Listener())
                .whenComplete((ws, err) -> {
                    connecting = false;
                    if (err != null) {
                        status = "error";
                        Throwable root = err.getCause() != null ? err.getCause() : err;
                        lastError = String.valueOf(root.getMessage());
                        return;
                    }
                    socket = ws;
                    if (!ntfyMode) {
                        JsonObject join = new JsonObject();
                        join.addProperty("t", "join");
                        join.addProperty("room", roomId);
                        ws.sendText(join.toString(), true);
                    }
                    status = "connected";
                    lastError = "";
                });
    }

    private static void closeSocket() {
        WebSocket ws = socket;
        socket = null;
        if (ws != null) {
            try {
                ws.sendClose(WebSocket.NORMAL_CLOSURE, "bye");
            } catch (Exception ignored) {
            }
        }
    }

    /** Sendet ein Marker-Event an alle Freunde im Raum (No-Op ohne Verbindung). */
    public static void send(JsonObject payload) {
        WebSocket ws = socket;
        SecretKeySpec k = aesKey;
        if (ws == null || k == null) return;
        String text = payload.toString();
        EXEC.execute(() -> {
            try {
                String d = encrypt(k, text);
                if (ntfyMode) {
                    HttpRequest req = HttpRequest.newBuilder(URI.create(ntfyUrl))
                            .timeout(Duration.ofSeconds(10))
                            .header("Cache", "no")
                            .POST(HttpRequest.BodyPublishers.ofString(d))
                            .build();
                    HTTP.sendAsync(req, HttpResponse.BodyHandlers.discarding()).whenComplete((r, e) -> {
                        if (e != null) lastError = String.valueOf(e.getMessage());
                        else if (r.statusCode() >= 300) lastError = "HTTP " + r.statusCode();
                        else sent++;
                    });
                } else {
                    JsonObject out = new JsonObject();
                    out.addProperty("t", "msg");
                    out.addProperty("d", d);
                    ws.sendText(out.toString(), true).join();
                    sent++;
                }
            } catch (Exception e) {
                lastError = String.valueOf(e.getMessage());
            }
        });
    }

    private static void handle(String raw) {
        try {
            JsonObject outer = JsonParser.parseString(raw).getAsJsonObject();
            String d;
            if (outer.has("event")) { // ntfy-Format
                if (!"message".equals(outer.get("event").getAsString())) return;
                d = outer.get("message").getAsString();
            } else { // eigener Relay
                if (!"msg".equals(outer.get("t").getAsString())) return;
                d = outer.get("d").getAsString();
            }
            JsonObject inner = JsonParser.parseString(decrypt(aesKey, d)).getAsJsonObject();
            received++;
            Minecraft.getInstance().execute(() -> MarkerManager.onRemote(inner));
        } catch (Exception ignored) {
            // falscher Schluessel / kaputte Nachricht -> ignorieren
        }
    }

    private static final class Listener implements WebSocket.Listener {
        private final StringBuilder buf = new StringBuilder();

        @Override
        public void onOpen(WebSocket ws) {
            ws.request(1);
        }

        @Override
        public CompletionStage<?> onText(WebSocket ws, CharSequence data, boolean last) {
            if (buf.length() + data.length() > 16384) {
                buf.setLength(0);
            } else {
                buf.append(data);
                if (last) {
                    String s = buf.toString();
                    buf.setLength(0);
                    handle(s);
                }
            }
            ws.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket ws, int code, String reason) {
            if (socket == ws) {
                socket = null;
                status = "disconnected";
            }
            return null;
        }

        @Override
        public void onError(WebSocket ws, Throwable error) {
            if (socket == ws) {
                socket = null;
                status = "error";
                lastError = String.valueOf(error.getMessage());
            }
        }
    }

    // ---- Krypto ----
    private static byte[] sha256(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    private static String encrypt(SecretKeySpec key, String plain) throws Exception {
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        byte[] all = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, all, 0, iv.length);
        System.arraycopy(ct, 0, all, iv.length, ct.length);
        return Base64.getEncoder().encodeToString(all);
    }

    private static String decrypt(SecretKeySpec key, String b64) throws Exception {
        byte[] all = Base64.getDecoder().decode(b64);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, all, 0, 12));
        return new String(c.doFinal(all, 12, all.length - 12), StandardCharsets.UTF_8);
    }
}
