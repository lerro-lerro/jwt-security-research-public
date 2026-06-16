/**
 * CVE-2022-21449 — Psychic Signature (ECDSA r=0, s=0).
 *
 * Uses Java JDK 17.0.2 which has a bug in sun.security.ec.ECDSASignature:
 * it accepts ECDSA signatures where both r and s are zero.
 *
 *     Signature sig = Signature.getInstance("SHA256withECDSA");
 *     sig.initVerify(ecPublicKey);
 *     sig.update(data);
 *     sig.verify(derSignature);  // returns true for r=0,s=0 on vulnerable JDK!
 *
 * This is a minimal HTTP server — no external libraries needed.
 */

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;

public class App {

    static PublicKey rsaPublicKey;
    static PublicKey ecPublicKey;

    public static void main(String[] args) throws Exception {
        rsaPublicKey = loadPublicKey("/keys/rsa_public.pem", "RSA");
        ecPublicKey  = loadPublicKey("/keys/ec_public.pem", "EC");

        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/verify", App::handleVerify);
        server.setExecutor(null);
        server.start();
        System.out.println("psychic-sig service running on :8080 (JDK " +
                           System.getProperty("java.version") + ")");
    }

    static void handleVerify(HttpExchange ex) throws IOException {
        if (!"GET".equals(ex.getRequestMethod())) {
            respond(ex, 405, "{\"error\":\"method not allowed\"}");
            return;
        }

        String jwt = extractJWT(ex);
        if (jwt == null) {
            respond(ex, 401, "{\"error\":\"missing token\"}");
            return;
        }

        String[] parts = jwt.split("\\.");
        if (parts.length != 3) {
            respond(ex, 401, "{\"error\":\"malformed token\"}");
            return;
        }

        try {
            String headerJson = decodeSegment(parts[0]);
            String alg = extractJsonString(headerJson, "alg");
            byte[] sigInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8);
            byte[] signature = parts[2].isEmpty()
                    ? new byte[0]
                    : Base64.getUrlDecoder().decode(padBase64(parts[2]));

            boolean verified = false;

            if ("RS256".equals(alg)) {
                verified = verifySig("SHA256withRSA", rsaPublicKey, sigInput, signature);
            } else if ("ES256".equals(alg)) {
                // VULNERABLE on JDK 17.0.2: Signature.verify() returns true
                // for DER-encoded signature with r=0, s=0 (MAYCAQACAQA=).
                verified = verifySig("SHA256withECDSA", ecPublicKey, sigInput, signature);
            }

            if (verified) {
                String payloadJson = decodeSegment(parts[1]);
                respond(ex, 200,
                    "{\"endpoint\":\"/api/v1/psychic-sig\"," +
                    "\"vulnerability\":\"psychic-sig\"," +
                    "\"cve\":\"CVE-2022-21449\"," +
                    "\"user\":" + payloadJson + "}");
            } else {
                respond(ex, 401, "{\"error\":\"invalid token\",\"reason\":\"verification failed\"}");
            }
        } catch (Exception e) {
            respond(ex, 401,
                "{\"error\":\"invalid token\",\"reason\":\"" + escapeJson(e.getMessage()) + "\"}");
        }
    }

    // ── Crypto helpers ────────────────────────────────────────────────────

    static boolean verifySig(String algo, PublicKey key, byte[] data, byte[] sig) {
        try {
            Signature s = Signature.getInstance(algo);
            s.initVerify(key);
            s.update(data);
            return s.verify(sig);
        } catch (Exception e) {
            return false;
        }
    }

    static PublicKey loadPublicKey(String path, String algorithm) throws Exception {
        String pem = Files.readString(Path.of(path));
        String base64Key = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(base64Key);
        KeyFactory kf = KeyFactory.getInstance(algorithm);
        return kf.generatePublic(new X509EncodedKeySpec(der));
    }

    // ── HTTP helpers ──────────────────────────────────────────────────────

    static String extractJWT(HttpExchange ex) {
        // Try Authorization header first
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        if (auth != null && auth.startsWith("Bearer ")) {
            return auth.substring(7).trim();
        }
        // Try cookie
        String cookie = ex.getRequestHeaders().getFirst("Cookie");
        if (cookie != null) {
            for (String part : cookie.split(";")) {
                String trimmed = part.trim();
                if (trimmed.startsWith("session_token=")) {
                    return trimmed.substring("session_token=".length());
                }
            }
        }
        return null;
    }

    static void respond(HttpExchange ex, int status, String json) throws IOException {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, body.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(body);
        }
    }

    static String decodeSegment(String segment) {
        return new String(Base64.getUrlDecoder().decode(padBase64(segment)), StandardCharsets.UTF_8);
    }

    static String padBase64(String s) {
        int pad = 4 - s.length() % 4;
        if (pad != 4) s += "=".repeat(pad);
        return s;
    }

    /** Minimal JSON string field extraction (no library needed). */
    static String extractJsonString(String json, String field) {
        String search = "\"" + field + "\"";
        int idx = json.indexOf(search);
        if (idx < 0) return "";
        idx = json.indexOf(":", idx) + 1;
        // Skip whitespace and opening quote
        while (idx < json.length() && (json.charAt(idx) == ' ' || json.charAt(idx) == '"')) idx++;
        int end = json.indexOf("\"", idx);
        return end > idx ? json.substring(idx, end) : "";
    }

    static String escapeJson(String s) {
        if (s == null) return "null";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }
}
