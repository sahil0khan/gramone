import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

public class GramOneServer {
    private static final int MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
    private static final String DEMO_USERNAME = "demo";
    private static final String DEMO_PASSWORD = "gramone123";
    private static final int PASSWORD_ITERATIONS = 310_000;
    private static final int PASSWORD_HASH_BYTES = 32;
    private static final int PASSWORD_SALT_BYTES = 16;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("[a-zA-Z0-9._-]{3,32}");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private static final CopyOnWriteArrayList<Complaint> complaints = new CopyOnWriteArrayList<>();
    private static final CopyOnWriteArrayList<Feedback> feedbackEntries = new CopyOnWriteArrayList<>();
    private static final Map<String, List<String>> savedHistory = new ConcurrentHashMap<>();
    private static final Map<String, ComplaintLocation> complaintLocations = new ConcurrentHashMap<>();
    private static final List<String> MILESTONES = List.of("Registered", "Noticed", "Action taken", "Resolved");

    public static void main(String[] args) throws IOException {
        try {
            Class.forName("org.postgresql.Driver");
        } catch (ClassNotFoundException error) {
            System.err.println("PostgreSQL JDBC driver is missing from the classpath: " + error.getMessage());
        }
        try {
            initializeAccountDatabase();
        } catch (SQLException error) {
            System.err.println("Unable to initialize the PostgreSQL account database: " + error.getMessage());
            System.err.println("Check GRAMONE_DB_URL, GRAMONE_DB_USER, and GRAMONE_DB_PASSWORD.");
            System.err.println("Starting the website; registration and non-demo accounts need PostgreSQL.");
        }
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/", GramOneServer::handleIndex);
        server.createContext("/login", GramOneServer::handleAccountAccess);
        server.createContext("/register", GramOneServer::handleAccountAccess);
        server.createContext("/api/complaints", GramOneServer::handleComplaints);
        server.createContext("/api/attachments", GramOneServer::handleAttachment);
        server.createContext("/api/feedback", GramOneServer::handleFeedback);
        server.createContext("/api/history", GramOneServer::handleHistory);
        server.createContext("/api/admin/complaints", GramOneServer::handleAdminStatus);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("GramOne is running at http://localhost:" + port);
    }

    private static void handleIndex(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            send(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        boolean authenticated = hasSession(exchange);
        String html;
        switch (path) {
            case "/login" -> {
                if (authenticated) {
                    redirect(exchange, "/");
                    return;
                }
                html = loginPage(safeNext(param(exchange.getRequestURI().getRawQuery(), "next")));
            }
            case "/file", "/track", "/feedback", "/history" -> {
                if (!authenticated) {
                    redirect(exchange, "/login?next=" + path);
                    return;
                }
                html = switch (path) {
                    case "/file" -> filePage();
                    case "/track" -> trackPage();
                    case "/history" -> historyPage();
                    default -> feedbackPage();
                };
            }
            case "/" -> html = homePage(authenticated);
            case "/logout" -> {
                logout(exchange);
                redirect(exchange, "/login");
                return;
            }
            default -> {
                send(exchange, 404, "text/plain", "Not Found");
                return;
            }
        }
        send(exchange, 200, "text/html; charset=UTF-8", html);
    }

    private static void handleAccountAccess(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        boolean registering = "/register".equals(path);
        if (!registering && !"/login".equals(path)) {
            send(exchange, 404, "text/plain", "Not Found");
            return;
        }
        if ("GET".equals(exchange.getRequestMethod())) {
            if (hasSession(exchange)) {
                redirect(exchange, "/");
                return;
            }
            String next = safeNext(param(exchange.getRequestURI().getRawQuery(), "next"));
            send(exchange, 200, "text/html; charset=UTF-8", registering ? registerPage(next) : loginPage(next));
            return;
        }
        if (!"POST".equals(exchange.getRequestMethod())) {
            send(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }
        String body;
        try {
            body = new String(readLimited(exchange.getRequestBody(), 4096), StandardCharsets.UTF_8);
        } catch (PayloadTooLargeException error) {
            send(exchange, 413, "text/plain; charset=UTF-8", "Login request is too large");
            return;
        }
        String identifier = param(body, "identifier");
        String password = param(body, "password");
        String next = safeNext(param(body, "next"));
        if (registering) {
            String fullName = param(body, "fullName");
            String username = param(body, "username");
            String email = param(body, "email");
            String passwordConfirm = param(body, "passwordConfirm");
            String validationError = validateRegistration(fullName, username, email, password, passwordConfirm);
            if (validationError != null) {
                send(exchange, 400, "text/html; charset=UTF-8", registerPage(next, validationError));
                return;
            }
            try {
                createAccount(fullName.trim(), username.trim(), email.trim(), password);
                authenticate(exchange, username.trim());
                redirect(exchange, next);
            } catch (SQLException error) {
                if ("23505".equals(error.getSQLState())) {
                    send(exchange, 409, "text/html; charset=UTF-8",
                            registerPage(next, "That username or email is already registered."));
                } else {
                    System.err.println("Account registration failed: " + error.getMessage());
                    send(exchange, 503, "text/html; charset=UTF-8",
                            registerPage(next, "Account could not be created because the database is not connected."));
                }
            } catch (GeneralSecurityException error) {
                System.err.println("Password hashing failed: " + error.getMessage());
                send(exchange, 500, "text/html; charset=UTF-8",
                        registerPage(next, "Unable to securely create the account. Please try again."));
            }
            return;
        }
        if (identifier == null || identifier.isBlank() || password == null || password.isEmpty()) {
            send(exchange, 400, "text/html; charset=UTF-8", loginPage(next, "Enter your username or email and password."));
            return;
        }
        if (DEMO_USERNAME.equalsIgnoreCase(identifier.trim()) && DEMO_PASSWORD.equals(password)) {
            authenticate(exchange, DEMO_USERNAME);
            redirect(exchange, next);
            return;
        }
        try {
            Account account = findAccount(identifier.trim());
            if (account != null && verifyPassword(password, account.passwordSalt, account.passwordHash)) {
                authenticate(exchange, account.username);
                redirect(exchange, next);
                return;
            }
        } catch (SQLException error) {
            System.err.println("Account sign-in failed: " + error.getMessage());
            send(exchange, 503, "text/html; charset=UTF-8",
                    loginPage(next, "Wrong password or username."));
            return;
        } catch (GeneralSecurityException error) {
            System.err.println("Password verification failed: " + error.getMessage());
            send(exchange, 500, "text/html; charset=UTF-8", loginPage(next, "Unable to verify your sign-in."));
            return;
        }
        send(exchange, 401, "text/html; charset=UTF-8", loginPage(next, "Invalid username/email or password."));
    }

    private static void handleFeedback(HttpExchange exchange) throws IOException {
        if (!requireSession(exchange)) return;
        if (!"POST".equals(exchange.getRequestMethod())) {
            send(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String complaintId = json(body, "complaintId");
        String rating = json(body, "rating");
        String message = json(body, "message");
        if (complaintId == null || complaintId.isBlank() || rating == null || message == null || message.isBlank()) {
            send(exchange, 400, "application/json", "{\"error\":\"Please complete all required fields\"}");
            return;
        }
        feedbackEntries.add(new Feedback(complaintId.trim(), rating, message.trim()));
        send(exchange, 201, "application/json", "{\"success\":true}");
    }

    private static void handleComplaints(HttpExchange exchange) throws IOException {
        if (!requireSession(exchange)) return;
        String method = exchange.getRequestMethod();
        if ("GET".equals(method)) {
            String query = exchange.getRequestURI().getRawQuery();
            String status = param(query, "status");
            String category = param(query, "category");
            String search = param(query, "search");
            List<Complaint> result = new ArrayList<>();
            for (Complaint complaint : complaints) {
                if (status != null && !status.isBlank() && !"All".equalsIgnoreCase(status)
                        && !complaint.status.equalsIgnoreCase(status)) continue;
                if (category != null && !category.isBlank() && !"All".equalsIgnoreCase(category)
                        && !complaint.category.equalsIgnoreCase(category)) continue;
                if (search != null && !search.isBlank()) {
                    String haystack = (complaint.title + " " + complaint.id + " " + complaint.ward).toLowerCase();
                    if (!haystack.contains(search.toLowerCase())) continue;
                }
                result.add(complaint);
            }
            send(exchange, 200, "application/json; charset=UTF-8", complaintsJson(result));
            return;
        }

        if ("POST".equals(method)) {
            String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
            if (contentType == null || !contentType.toLowerCase(Locale.ROOT).startsWith("multipart/form-data;")) {
                send(exchange, 400, "application/json", "{\"error\":\"Complaint form must use multipart form data\"}");
                return;
            }
            String boundary = multipartBoundary(contentType);
            if (boundary == null) {
                send(exchange, 400, "application/json", "{\"error\":\"Invalid upload form boundary\"}");
                return;
            }
            String lengthHeader = exchange.getRequestHeaders().getFirst("Content-Length");
            if (lengthHeader != null && Long.parseLong(lengthHeader) > MAX_UPLOAD_BYTES + 65536L) {
                send(exchange, 413, "application/json", "{\"error\":\"Upload must be smaller than 10 MB\"}");
                return;
            }
            byte[] requestBody;
            try {
                requestBody = readLimited(exchange.getRequestBody(), MAX_UPLOAD_BYTES + 65536);
            } catch (PayloadTooLargeException error) {
                send(exchange, 413, "application/json", "{\"error\":\"Upload must be smaller than 10 MB\"}");
                return;
            }
            MultipartForm form;
            try {
                form = parseMultipart(requestBody, boundary);
            } catch (IllegalArgumentException error) {
                send(exchange, 400, "application/json", "{\"error\":\"Invalid complaint form data\"}");
                return;
            }
            String title = form.fields.get("title");
            String category = form.fields.get("category");
            String ward = form.fields.get("ward");
            String name = form.fields.get("name");
            if (title == null || title.isBlank() || category == null || ward == null || name == null) {
                send(exchange, 400, "application/json", "{\"error\":\"Please complete all required fields\"}");
                return;
            }
            StoredFile attachment = form.file;
            if (attachment != null && attachment.data.length > MAX_UPLOAD_BYTES) {
                send(exchange, 413, "application/json", "{\"error\":\"Attachment must be smaller than 10 MB\"}");
                return;
            }
            if (attachment != null && !allowedAttachment(attachment.filename)) {
                send(exchange, 400, "application/json", "{\"error\":\"Attach a JPG, PNG, GIF, WEBP, PDF, or TXT file\"}");
                return;
            }
            String id = "GP-" + LocalDate.now().getYear() + "-" + String.format("%04d", 1000 + complaints.size() + (int)(Math.random() * 700));
            String date = LocalDate.now().format(DateTimeFormatter.ISO_LOCAL_DATE);
            Complaint complaint = new Complaint(id, title.trim(), category, ward, name.trim(), "Registered", date, attachment);
            Double latitude = parseCoordinate(form.fields.get("latitude"), -90, 90);
            Double longitude = parseCoordinate(form.fields.get("longitude"), -180, 180);
            String place = form.fields.get("location");
            place = place == null ? "" : place.trim();
            if (place.length() > 200) place = place.substring(0, 200);
            if (latitude != null || !place.isEmpty()) {
                complaintLocations.put(id, new ComplaintLocation(latitude, longitude, place));
            }
            complaints.add(0, complaint);
            saveToHistory(sessionUsername(exchange), id);
            send(exchange, 201, "application/json", "{\"success\":true,\"id\":\"" + id + "\"}");
            return;
        }
        send(exchange, 405, "text/plain", "Method Not Allowed");
    }

    private static void handleAttachment(HttpExchange exchange) throws IOException {
        if (!requireSession(exchange)) return;
        if (!"GET".equals(exchange.getRequestMethod())) {
            send(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        String prefix = "/api/attachments/";
        String suffix = "/file";
        if (!path.startsWith(prefix) || !path.endsWith(suffix)) {
            send(exchange, 404, "text/plain", "Not Found");
            return;
        }
        String id = path.substring(prefix.length(), path.length() - suffix.length());
        Complaint complaint = complaints.stream().filter(item -> item.id.equals(id)).findFirst().orElse(null);
        if (complaint == null || complaint.attachment == null) {
            send(exchange, 404, "text/plain; charset=UTF-8", "Attachment not found");
            return;
        }
        exchange.getResponseHeaders().set("Content-Type", complaint.attachment.contentType);
        exchange.getResponseHeaders().set("Content-Disposition",
                "attachment; filename=\"" + safeHeaderFilename(complaint.attachment.filename) + "\"");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(200, complaint.attachment.data.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(complaint.attachment.data);
        }
    }

    private static String multipartBoundary(String contentType) {
        for (String part : contentType.split(";")) {
            String trimmed = part.trim();
            if (trimmed.toLowerCase(Locale.ROOT).startsWith("boundary=")) {
                String boundary = trimmed.substring("boundary=".length()).trim();
                if (boundary.length() >= 2 && boundary.startsWith("\"") && boundary.endsWith("\"")) {
                    boundary = boundary.substring(1, boundary.length() - 1);
                }
                return boundary.isBlank() || boundary.length() > 200 ? null : boundary;
            }
        }
        return null;
    }

    private static byte[] readLimited(InputStream input, int limit) throws IOException {
        byte[] buffer = new byte[8192];
        java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
        int read;
        while ((read = input.read(buffer)) != -1) {
            if (output.size() + read > limit) throw new PayloadTooLargeException();
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static MultipartForm parseMultipart(byte[] body, String boundary) {
        String raw = new String(body, StandardCharsets.ISO_8859_1);
        String delimiter = "--" + boundary;
        String partSeparator = "\r\n" + delimiter;
        Map<String, String> fields = new HashMap<>();
        StoredFile file = null;
        int cursor = raw.indexOf(delimiter);
        if (cursor < 0) throw new IllegalArgumentException("Missing multipart delimiter");
        while (cursor >= 0) {
            cursor += delimiter.length();
            if (raw.startsWith("--", cursor)) break;
            if (!raw.startsWith("\r\n", cursor)) throw new IllegalArgumentException("Malformed multipart delimiter");
            int headerStart = cursor + 2;
            int contentStart = raw.indexOf("\r\n\r\n", headerStart);
            if (contentStart < 0) throw new IllegalArgumentException("Missing multipart headers");
            String headers = raw.substring(headerStart, contentStart);
            contentStart += 4;
            int contentEnd = raw.indexOf(partSeparator, contentStart);
            if (contentEnd < 0) throw new IllegalArgumentException("Missing multipart terminator");

            String disposition = headerValue(headers, "Content-Disposition");
            String fieldName = dispositionParameter(disposition, "name");
            String filename = dispositionParameter(disposition, "filename");
            if (fieldName != null && filename != null && !filename.isBlank()) {
                String cleanFilename = safeHeaderFilename(filename);
                int startByte = contentStart;
                int endByte = contentEnd;
                byte[] fileBytes = java.util.Arrays.copyOfRange(body, startByte, endByte);
                file = new StoredFile(cleanFilename, attachmentContentType(cleanFilename), fileBytes);
            } else if (fieldName != null) {
                fields.put(fieldName, new String(body, contentStart, contentEnd - contentStart, StandardCharsets.UTF_8));
            }
            cursor = contentEnd + 2;
        }
        return new MultipartForm(fields, file);
    }

    private static String headerValue(String headers, String name) {
        for (String line : headers.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase(name)) {
                return line.substring(colon + 1).trim();
            }
        }
        return "";
    }

    private static String dispositionParameter(String disposition, String key) {
        String marker = key + "=";
        int start = disposition.toLowerCase(Locale.ROOT).indexOf(marker.toLowerCase(Locale.ROOT));
        if (start < 0) return null;
        start += marker.length();
        if (start < disposition.length() && disposition.charAt(start) == '"') {
            int end = disposition.indexOf('"', start + 1);
            return end < 0 ? null : disposition.substring(start + 1, end);
        }
        int end = disposition.indexOf(';', start);
        return (end < 0 ? disposition.substring(start) : disposition.substring(start, end)).trim();
    }

    private static boolean allowedAttachment(String filename) {
        String lower = filename.toLowerCase(Locale.ROOT);
        return lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".png")
                || lower.endsWith(".gif") || lower.endsWith(".webp") || lower.endsWith(".pdf")
                || lower.endsWith(".txt");
    }

    private static String attachmentContentType(String filename) {
        String lower = filename.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".gif")) return "image/gif";
        if (lower.endsWith(".webp")) return "image/webp";
        if (lower.endsWith(".pdf")) return "application/pdf";
        return "text/plain; charset=UTF-8";
    }

    private static String safeHeaderFilename(String filename) {
        String cleaned = filename.replace("\\", "/");
        cleaned = cleaned.substring(cleaned.lastIndexOf('/') + 1).replaceAll("[\\r\\n\\\"]", "_");
        return cleaned.isBlank() ? "attachment" : cleaned;
    }

    private static String jsonEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }

    private static String param(String query, String key) {
        if (query == null) return null;
        for (String part : query.split("&")) {
            String[] pair = part.split("=", 2);
            if (pair.length == 2 && pair[0].equalsIgnoreCase(key)) {
                return URLDecoder.decode(pair[1], StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static String json(String body, String key) {
        String marker = "\"" + key + "\"";
        int index = body.indexOf(marker);
        if (index < 0) return null;
        int colon = body.indexOf(':', index + marker.length());
        if (colon < 0) return null;
        int quote = body.indexOf('"', colon);
        if (quote < 0) return null;
        int end = quote + 1;
        StringBuilder value = new StringBuilder();
        while (end < body.length()) {
            char c = body.charAt(end++);
            if (c == '\\' && end < body.length()) {
                char escaped = body.charAt(end++);
                value.append(escaped == 'n' ? '\n' : escaped);
            } else if (c == '"') {
                break;
            } else {
                value.append(c);
            }
        }
        return value.toString();
    }

    private static String complaintsJson(List<Complaint> data) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < data.size(); i++) {
            Complaint c = data.get(i);
            if (i > 0) sb.append(',');
            sb.append('{')
              .append("\"id\":\"").append(esc(c.id)).append("\",")
              .append("\"title\":\"").append(esc(c.title)).append("\",")
              .append("\"category\":\"").append(esc(c.category)).append("\",")
              .append("\"ward\":\"").append(esc(c.ward)).append("\",")
              .append("\"name\":\"").append(esc(c.name)).append("\",")
              .append("\"status\":\"").append(esc(c.status)).append("\",")
              .append("\"date\":\"").append(esc(c.date)).append("\",")
              .append("\"attachmentName\":").append(c.attachment == null ? "null" : "\"" + jsonEscape(c.attachment.filename) + "\"").append(',')
              .append("\"attachmentUrl\":").append(c.attachment == null ? "null" : "\"/api/attachments/" + esc(c.id) + "/file\"").append(",\"location\":").append(locationJson(c.id)).append('}');
        }
        return sb.append(']').toString();
    }

    private static String esc(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    private static void send(HttpExchange exchange, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private record Complaint(String id, String title, String category, String ward, String name, String status, String date, StoredFile attachment) {}
    private record Feedback(String complaintId, String rating, String message) {}
    private record Account(String fullName, String username, String email, byte[] passwordSalt, byte[] passwordHash) {}
    private record Session(String username, long expiresAt) {}
    private record StoredFile(String filename, String contentType, byte[] data) {}
    private record MultipartForm(Map<String, String> fields, StoredFile file) {}
    private record ComplaintLocation(Double lat, Double lng, String label) {}
    private static class PayloadTooLargeException extends IOException {}

    private static boolean hasSession(HttpExchange exchange) {
        String cookieHeader = exchange.getRequestHeaders().getFirst("Cookie");
        if (cookieHeader == null) return false;
        for (String cookie : cookieHeader.split(";")) {
            String[] parts = cookie.trim().split("=", 2);
            if (parts.length == 2 && parts[0].equals("GRAMONE_SESSION")) {
                Session session = sessions.get(parts[1]);
                if (session == null) return false;
                if (session.expiresAt > System.currentTimeMillis()) return true;
                sessions.remove(parts[1]);
                return false;
            }
        }
        return false;
    }

    private static boolean requireSession(HttpExchange exchange) throws IOException {
        if (hasSession(exchange)) return true;
        send(exchange, 401, "application/json; charset=UTF-8", "{\"error\":\"Please sign in to continue\"}");
        return false;
    }

    private static void setSessionCookie(HttpExchange exchange, String token) {
        exchange.getResponseHeaders().add("Set-Cookie",
                "GRAMONE_SESSION=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800");
    }

    private static void authenticate(HttpExchange exchange, String username) {
        String token = UUID.randomUUID().toString();
        sessions.put(token, new Session(username, System.currentTimeMillis() + 8 * 60 * 60 * 1000L));
        setSessionCookie(exchange, token);
    }

    private static void initializeAccountDatabase() throws SQLException {
        String url = environment("GRAMONE_DB_URL", "jdbc:postgresql://localhost:5432/gramone");
        String user = environment("GRAMONE_DB_USER", "gramone");
        String password = System.getenv("GRAMONE_DB_PASSWORD");
        if (password == null || password.isBlank()) {
            throw new SQLException("GRAMONE_DB_PASSWORD is not set.");
        }
        try (Connection connection = DriverManager.getConnection(url, user, password);
             Statement statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS gramone_accounts (
                        id BIGSERIAL PRIMARY KEY,
                        full_name VARCHAR(100) NOT NULL,
                        username VARCHAR(32) NOT NULL UNIQUE,
                        email VARCHAR(254) NOT NULL UNIQUE,
                        password_salt BYTEA NOT NULL,
                        password_hash BYTEA NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )
                    """);
        }
    }

    private static String environment(String key, String defaultValue) {
        String value = System.getenv(key);
        return value == null || value.isBlank() ? defaultValue : value;
    }

    private static String validateRegistration(String fullName, String username, String email,
                                               String password, String passwordConfirm) {
        if (fullName == null || fullName.trim().length() < 2 || fullName.trim().length() > 100) {
            return "Enter your name (2 to 100 characters).";
        }
        if (username == null || !USERNAME_PATTERN.matcher(username.trim()).matches()) {
            return "Username must be 3 to 32 characters and use letters, numbers, dots, underscores, or hyphens.";
        }
        if (email == null || email.length() > 254 || !EMAIL_PATTERN.matcher(email.trim()).matches()) {
            return "Enter a valid email address.";
        }
        if (password == null || password.length() < 10 || password.length() > 128) {
            return "Password must be between 10 and 128 characters.";
        }
        if (!password.equals(passwordConfirm)) {
            return "The passwords do not match.";
        }
        return null;
    }

    private static void createAccount(String fullName, String username, String email, String password)
            throws SQLException, GeneralSecurityException {
        byte[] salt = new byte[PASSWORD_SALT_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        byte[] passwordHash = passwordHash(password, salt);
        String sql = """
                INSERT INTO gramone_accounts (full_name, username, email, password_salt, password_hash)
                VALUES (?, ?, ?, ?, ?)
                """;
        try (Connection connection = accountConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, fullName.trim());
            statement.setString(2, username.trim().toLowerCase(Locale.ROOT));
            statement.setString(3, email.trim().toLowerCase(Locale.ROOT));
            statement.setBytes(4, salt);
            statement.setBytes(5, passwordHash);
            statement.executeUpdate();
        } finally {
            Arrays.fill(passwordHash, (byte) 0);
            Arrays.fill(salt, (byte) 0);
        }
    }

    private static Account findAccount(String identifier) throws SQLException {
        String sql = """
                SELECT full_name, username, email, password_salt, password_hash
                FROM gramone_accounts
                WHERE username = ? OR email = ?
                """;
        String normalized = identifier.toLowerCase(Locale.ROOT);
        try (Connection connection = accountConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, normalized);
            statement.setString(2, normalized);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) return null;
                return new Account(result.getString("full_name"), result.getString("username"),
                        result.getString("email"), result.getBytes("password_salt"),
                        result.getBytes("password_hash"));
            }
        }
    }

    private static Connection accountConnection() throws SQLException {
        return DriverManager.getConnection(
                environment("GRAMONE_DB_URL", "jdbc:postgresql://localhost:5432/gramone"),
                environment("GRAMONE_DB_USER", "gramone"),
                System.getenv("GRAMONE_DB_PASSWORD"));
    }

    private static boolean verifyPassword(String password, byte[] salt, byte[] expectedHash)
            throws GeneralSecurityException {
        byte[] actualHash = passwordHash(password, salt);
        try {
            return MessageDigest.isEqual(actualHash, expectedHash);
        } finally {
            Arrays.fill(actualHash, (byte) 0);
        }
    }

    private static byte[] passwordHash(String password, byte[] salt) throws GeneralSecurityException {
        char[] passwordChars = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(passwordChars, salt, PASSWORD_ITERATIONS, PASSWORD_HASH_BYTES * 8);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            Arrays.fill(passwordChars, '\0');
        }
    }

    private static void logout(HttpExchange exchange) {
        String cookieHeader = exchange.getRequestHeaders().getFirst("Cookie");
        if (cookieHeader != null) {
            for (String cookie : cookieHeader.split(";")) {
                String[] parts = cookie.trim().split("=", 2);
                if (parts.length == 2 && parts[0].equals("GRAMONE_SESSION")) {
                    sessions.remove(parts[1]);
                }
            }
        }
        exchange.getResponseHeaders().add("Set-Cookie",
                "GRAMONE_SESSION=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    }

    private static void redirect(HttpExchange exchange, String location) throws IOException {
        exchange.getResponseHeaders().set("Location", location);
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(303, -1);
        exchange.close();
    }

    private static String safeNext(String next) {
        if ("/file".equals(next) || "/track".equals(next) || "/feedback".equals(next) || "/history".equals(next)) return next;
        return "/";
    }

    private static String htmlEscape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static String homePage(boolean authenticated) {
        String content = """
<header class="page-heading"><span class="eyebrow">GRAM PANCHAYAT PORTAL</span><h1>Services</h1><p>Choose what you need today.</p></header>
<section class="service-grid">
  <a class="service-card" href="/file"><span class="service-number">01</span><h2>File complaint</h2><p>Submit an issue to your Gram Panchayat.</p><span class="card-arrow">Open service <b>→</b></span></a>
  <a class="service-card" href="/track"><span class="service-number">02</span><h2>Track complaint</h2><p>Check the latest status of a submitted complaint.</p><span class="card-arrow">Open service <b>→</b></span></a>
  <a class="service-card" href="/feedback"><span class="service-number">03</span><h2>Complaint feedback</h2><p>Share feedback about a complaint or its resolution.</p><span class="card-arrow">Open service <b>→</b></span></a>
</section>
""";
        return pageHtml("Services", content, "", authenticated);
    }

    private static String sessionUsername(HttpExchange exchange) {
        String cookieHeader = exchange.getRequestHeaders().getFirst("Cookie");
        if (cookieHeader == null) return null;
        for (String cookie : cookieHeader.split(";")) {
            String[] parts = cookie.trim().split("=", 2);
            if (parts.length == 2 && parts[0].equals("GRAMONE_SESSION")) {
                Session session = sessions.get(parts[1]);
                if (session == null || session.expiresAt <= System.currentTimeMillis()) return null;
                return session.username;
            }
        }
        return null;
    }

    private static Complaint findComplaint(String id) {
        if (id == null) return null;
        return complaints.stream().filter(item -> item.id.equalsIgnoreCase(id.trim())).findFirst().orElse(null);
    }

    private static void saveToHistory(String username, String complaintId) {
        if (username == null || complaintId == null) return;
        List<String> ids = savedHistory.computeIfAbsent(username, key -> new CopyOnWriteArrayList<>());
        if (!ids.contains(complaintId)) ids.add(complaintId);
    }

    private static void handleHistory(HttpExchange exchange) throws IOException {
        if (!requireSession(exchange)) return;
        String username = sessionUsername(exchange);
        List<String> ids = savedHistory.computeIfAbsent(username, key -> new CopyOnWriteArrayList<>());
        String method = exchange.getRequestMethod();
        if ("GET".equals(method)) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (String id : ids) {
                Complaint complaint = findComplaint(id);
                if (complaint == null) continue;
                if (!first) sb.append(',');
                first = false;
                sb.append("{\"id\":\"").append(esc(complaint.id)).append("\",")
                  .append("\"title\":\"").append(esc(complaint.title)).append("\",")
                  .append("\"status\":\"").append(esc(complaint.status)).append("\",")
                  .append("\"date\":\"").append(esc(complaint.date)).append("\"}");
            }
            send(exchange, 200, "application/json; charset=UTF-8", sb.append(']').toString());
            return;
        }
        if ("POST".equals(method)) {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Complaint complaint = findComplaint(json(body, "complaintId"));
            if (complaint == null) {
                send(exchange, 404, "application/json; charset=UTF-8", "{\"error\":\"No complaint found with that reference ID\"}");
                return;
            }
            saveToHistory(username, complaint.id);
            send(exchange, 201, "application/json", "{\"success\":true}");
            return;
        }
        if ("DELETE".equals(method)) {
            Complaint complaint = findComplaint(param(exchange.getRequestURI().getRawQuery(), "id"));
            if (complaint != null) ids.remove(complaint.id);
            send(exchange, 200, "application/json", "{\"success\":true}");
            return;
        }
        send(exchange, 405, "text/plain", "Method Not Allowed");
    }

    private static String historyPage() {
        String content = """
<header class="page-heading"><span class="eyebrow">SAVED COMPLAINTS</span><h1>Saved complaints</h1><p>Complaints you chose to keep here, so you can check on them anytime.</p></header>
<section class="form-card" id="historyList" aria-live="polite">Loading your saved complaints...</section>
""";
        String script = """
function progressHtml(status){
  const labels=['Complaint registered','Noticed','Action taken','Complaint resolved'];
  const stage=Math.max(0,['Registered','Noticed','Action taken','Resolved'].indexOf(status));
  return '<ol class="progress" aria-label="Complaint progress">'+labels.map((label,i)=>{
    const cls=i<stage?'done':(i===stage?'current':'');
    return '<li class="'+cls+'"><span class="dot">'+(i<stage?'&#10003;':(i+1))+'</span><span class="lbl">'+label+'</span></li>';
  }).join('')+'</ol>';
}
async function loadHistory(){
  const box=document.getElementById('historyList');
  try{
    const response=await fetch('/api/history');if(!response.ok)throw new Error('Unable to load saved complaints');
    const items=await response.json();
    box.innerHTML='';
    if(items.length===0){box.innerHTML='<p class="result-card">You have not saved any complaints yet. Tick "Save this reference ID" when you file one.</p>';return}
    items.forEach(item=>{
      const row=document.createElement('div');row.className='history-row';
      row.innerHTML='<div><strong></strong><small></small>'+progressHtml(item.status)+'</div><div class="history-actions"><a class="btn btn-primary" href="/track?id='+encodeURIComponent(item.id)+'">Track</a><button class="btn btn-ghost" type="button">Remove</button></div>';
      row.querySelector('strong').textContent=item.id+' · '+item.title;
      row.querySelector('small').textContent=item.status+' · Filed '+item.date;
      row.querySelector('button').addEventListener('click',async()=>{await fetch('/api/history?id='+encodeURIComponent(item.id),{method:'DELETE'});loadHistory()});
      box.appendChild(row);
    });
  }catch(error){box.textContent=error.message}
}
loadHistory();
""";
    return pageHtml("Saved complaints", content, script, true);
}

    private static void handleAdminStatus(HttpExchange exchange) throws IOException {
        String expected = System.getenv("GRAMONE_ADMIN_TOKEN");
        if (expected == null || expected.isBlank()) {
            send(exchange, 404, "text/plain", "Not Found");
            return;
        }
        String given = exchange.getRequestHeaders().getFirst("X-Admin-Token");
        if (given == null || !MessageDigest.isEqual(given.getBytes(StandardCharsets.UTF_8), expected.getBytes(StandardCharsets.UTF_8))) {
            send(exchange, 401, "application/json; charset=UTF-8", "{\"error\":\"Not allowed\"}");
            return;
        }
        if (!"POST".equals(exchange.getRequestMethod())) {
            send(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }
        String query = exchange.getRequestURI().getRawQuery();
        Complaint complaint = findComplaint(param(query, "id"));
        String status = param(query, "status");
        if (complaint == null) {
            send(exchange, 404, "application/json; charset=UTF-8", "{\"error\":\"No complaint found with that reference ID\"}");
            return;
        }
        if (status == null || !MILESTONES.contains(status)) {
            send(exchange, 400, "application/json; charset=UTF-8", "{\"error\":\"Status must be Registered, Noticed, Action taken or Resolved\"}");
            return;
        }
        int index = complaints.indexOf(complaint);
        complaints.set(index, new Complaint(complaint.id, complaint.title, complaint.category, complaint.ward,
                complaint.name, status, complaint.date, complaint.attachment));
        send(exchange, 200, "application/json", "{\"success\":true}");
    }

    private static Double parseCoordinate(String value, double min, double max) {
        if (value == null || value.isBlank()) return null;
        try {
            double number = Double.parseDouble(value.trim());
            return number >= min && number <= max ? number : null;
        } catch (NumberFormatException error) {
            return null;
        }
    }

    private static String locationJson(String complaintId) {
        ComplaintLocation location = complaintLocations.get(complaintId);
        if (location == null) return "null";
        return "{\"lat\":" + (location.lat() == null ? "null" : location.lat())
                + ",\"lng\":" + (location.lng() == null ? "null" : location.lng())
                + ",\"label\":\"" + jsonEscape(location.label()) + "\"}";
    }

    private static String loginPage(String next) {
        return loginPage(next, "");
    }

    private static String loginPage(String next, String error) {
        String content = """
<header class="page-heading"><span class="eyebrow">ACCOUNT ACCESS</span><h1>Sign in</h1><p>Welcome back. Sign in to continue.</p></header>
<form class="form-card login-card" method="post" action="/login">
  <input type="hidden" name="next" value="__NEXT__">
  <div class="field"><label for="identifier">Username or email</label><input id="identifier" name="identifier" required autocomplete="username" placeholder="Enter your username or email"></div>
  <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" required autocomplete="current-password" placeholder="Enter your password"></div>
  <p class="login-error" role="alert">__ERROR__</p>
  <div class="form-actions"><button class="btn btn-primary" type="submit">Sign in</button></div>
  <p class="account-prompt">New to GramOne? <a href="/register?next=__NEXT__">Create an account</a></p>
</form>
""".replace("__NEXT__", htmlEscape(next)).replace("__ERROR__", htmlEscape(error));
        return pageHtml("Sign in", content, "", false);
    }

    private static String registerPage(String next) {
        return registerPage(next, "");
    }

    private static String registerPage(String next, String error) {
        String content = """
<header class="page-heading"><span class="eyebrow">ACCOUNT ACCESS</span><h1>Create account</h1><p>It only takes a minute to get started.</p></header>
<form class="form-card login-card" method="post" action="/register">
  <input type="hidden" name="next" value="__NEXT__">
  <div class="field"><label for="fullName">Full name</label><input id="fullName" name="fullName" required maxlength="100" autocomplete="name" placeholder="Your full name"></div>
  <div class="field"><label for="username">Username</label><input id="username" name="username" required minlength="3" maxlength="32" pattern="[A-Za-z0-9._-]{3,32}" autocomplete="username" placeholder="Choose a username"></div>
  <div class="field"><label for="email">Email address</label><input id="email" name="email" type="email" required maxlength="254" autocomplete="email" placeholder="you@example.com"></div>
  <div class="field"><label for="password">Password</label><input id="password" name="password" type="password" required minlength="10" maxlength="128" autocomplete="new-password" placeholder="At least 10 characters"></div>
  <div class="field"><label for="passwordConfirm">Confirm password</label><input id="passwordConfirm" name="passwordConfirm" type="password" required minlength="10" maxlength="128" autocomplete="new-password" placeholder="Enter the password again"></div>
  <p class="login-error" role="alert">__ERROR__</p>
  <div class="form-actions"><button class="btn btn-primary" type="submit">Create account</button></div>
  <p class="account-prompt">Already registered? <a href="/login?next=__NEXT__">Sign in</a></p>
</form>
""".replace("__NEXT__", htmlEscape(next)).replace("__ERROR__", htmlEscape(error));
        return pageHtml("Create account", content, "", false);
    }

    private static String filePage() {
        String content = """
<header class="page-heading"><span class="eyebrow">SERVICE 01</span><h1>File complaint</h1><p>Tell us what is wrong and where. We will take it from there.</p></header>
<form class="form-card" id="complaintForm">
  <div class="field"><label for="title">Complaint title</label><input id="title" name="title" required maxlength="140" placeholder="Brief description of the issue"></div>
  <div class="form-grid">
    <div class="field"><label for="category">Category</label><select id="category" name="category" required><option value="">Select category</option><option>Roads</option><option>Water</option><option>Sanitation</option><option>Lighting</option><option>Health</option><option>Other</option></select></div>
    <div class="field"><label for="ward">Ward</label><select id="ward" name="ward" required><option value="">Select ward</option><option>Ward 1</option><option>Ward 2</option><option>Ward 3</option><option>Ward 4</option><option>Ward 5</option><option>Ward 6</option></select></div>
  </div>
  <div class="field"><label for="name">Your name</label><input id="name" name="name" required maxlength="100" placeholder="Full name"></div>
  <div class="field"><label for="details">Additional details</label><textarea id="details" name="details" maxlength="1000" placeholder="Location or other relevant details"></textarea></div>
  <div class="field"><label for="attachment">Attach a file <span class="optional">(optional)</span></label><input id="attachment" name="attachment" type="file" accept=".jpg,.jpeg,.png,.gif,.webp,.pdf,.txt,image/jpeg,image/png,image/gif,image/webp,application/pdf,text/plain"><small class="field-hint">JPG, PNG, GIF, WEBP, PDF, or TXT · Up to 10 MB</small></div>
  <div class="field"><label for="location">Location <span class="optional">(optional)</span></label><input id="location" name="location" maxlength="200" placeholder="Street, landmark or area"></div>
  <div class="geo-row"><button class="btn btn-ghost" type="button" id="useLocation">Use my current location</button><span class="field-hint" id="geoStatus"></span></div>
  <input type="hidden" id="latitude" name="latitude"><input type="hidden" id="longitude" name="longitude">
  <div class="form-actions"><button class="btn btn-primary" type="submit">Submit complaint</button></div>
  <p class="form-message" id="formMessage" role="status"></p>
</form>
""";
        String script = """
document.getElementById('useLocation').addEventListener('click',()=>{
  const status=document.getElementById('geoStatus');
  if(!navigator.geolocation){status.textContent='Your browser cannot share your location. Type it in instead.';return}
  status.textContent='Finding you...';
  navigator.geolocation.getCurrentPosition(pos=>{
    document.getElementById('latitude').value=pos.coords.latitude.toFixed(6);
    document.getElementById('longitude').value=pos.coords.longitude.toFixed(6);
    status.textContent='Location captured.';
  },()=>{status.textContent='Could not get your location. Type it in instead.';},{enableHighAccuracy:true,timeout:10000});
});
document.getElementById('complaintForm').addEventListener('submit',async e=>{
  e.preventDefault();const message=document.getElementById('formMessage');message.textContent='Sending your complaint...';
  const file=document.getElementById('attachment').files[0];
  if(file&&file.size>10*1024*1024){message.textContent='Attachment must be smaller than 10 MB';return}
  try{
    const response=await fetch('/api/complaints',{method:'POST',body:new FormData(e.target)});
    const result=await response.json();if(!response.ok)throw new Error(result.error||'Unable to submit complaint');
    message.textContent='Complaint submitted. Reference ID: '+result.id;e.target.reset();
  }catch(error){message.textContent=error.message}
});
""";
        return pageHtml("File complaint", content, script, true);
    }

    private static String trackPage() {
        String content = """
<header class="page-heading"><span class="eyebrow">SERVICE 02</span><h1>Track complaint</h1><p>Paste the reference ID from your receipt to see where things stand.</p></header>
<form class="form-card compact" id="trackForm">
  <div class="field"><label for="complaintId">Complaint reference ID</label><div class="input-action"><input id="complaintId" required placeholder="e.g. GP-2026-1042"><button class="btn btn-primary" type="submit">Track</button></div></div>
  <section class="result-card" id="trackResult" aria-live="polite">Your complaint status will show up here.</section>
</form>
""";
        String script = """
document.getElementById('trackForm').addEventListener('submit',async e=>{
  e.preventDefault();const id=document.getElementById('complaintId').value.trim();const box=document.getElementById('trackResult');box.textContent='Looking it up...';
  try{
    const response=await fetch('/api/complaints');if(!response.ok)throw new Error('Unable to load complaints');
    const data=await response.json();const complaint=data.find(item=>item.id.toLowerCase()===id.toLowerCase());
    if(!complaint){box.textContent='No complaint found with that reference ID.';return}
    const attachment=complaint.attachmentUrl?'<p><a class="attachment-link" href="'+escapeHtml(complaint.attachmentUrl)+'">Download attachment: '+escapeHtml(complaint.attachmentName)+'</a></p>':'';
    box.innerHTML='<span class="status">'+escapeHtml(complaint.status)+'</span><h2>'+escapeHtml(complaint.title)+'</h2><p>'+escapeHtml(complaint.id)+' · '+escapeHtml(complaint.category)+' · '+escapeHtml(complaint.ward)+'</p><small>Filed '+escapeHtml(complaint.date)+'</small>'+attachment;
    box.insertAdjacentHTML('beforeend',progressHtml(complaint.status));
    box.insertAdjacentHTML('beforeend',locationHtml(complaint.location));
  }catch(error){box.textContent=error.message}
});
function escapeHtml(value){const node=document.createElement('span');node.textContent=value;return node.innerHTML}
function progressHtml(status){
  const labels=['Complaint registered','Noticed','Action taken','Complaint resolved'];
  const stage=Math.max(0,['Registered','Noticed','Action taken','Resolved'].indexOf(status));
  return '<ol class="progress" aria-label="Complaint progress">'+labels.map((label,i)=>{
    const cls=i<stage?'done':(i===stage?'current':'');
    return '<li class="'+cls+'"><span class="dot">'+(i<stage?'&#10003;':(i+1))+'</span><span class="lbl">'+label+'</span></li>';
  }).join('')+'</ol>';
}
function locationHtml(loc){
  if(!loc) return '';
  const label=loc.label||'Shared location';
  const map=(loc.lat!==null&&loc.lng!==null)?' · <a class="attachment-link" href="https://www.openstreetmap.org/?mlat='+loc.lat+'&mlon='+loc.lng+'#map=17/'+loc.lat+'/'+loc.lng+'" target="_blank" rel="noopener">View on map</a>':'';
  return '<p class="loc-line">Location: '+escapeHtml(label)+map+'</p>';
}
const prefill=new URLSearchParams(location.search).get('id');
if(prefill){document.getElementById('complaintId').value=prefill;document.getElementById('trackForm').requestSubmit();}
""";
        return pageHtml("Track complaint", content, script, true);
    }

    private static String feedbackPage() {
        String content = """
<header class="page-heading"><span class="eyebrow">SERVICE 03</span><h1>Complaint feedback</h1><p>Tell us how we handled your complaint. Honest feedback helps us do better.</p></header>
<form class="form-card" id="feedbackForm">
  <div class="field"><label for="feedbackComplaintId">Complaint reference ID</label><input id="feedbackComplaintId" name="complaintId" required placeholder="e.g. GP-2026-1042"></div>
  <div class="field"><label for="rating">Your rating</label><select id="rating" name="rating" required><option value="">Select a rating</option><option value="5">5 - Excellent</option><option value="4">4 - Good</option><option value="3">3 - Fair</option><option value="2">2 - Poor</option><option value="1">1 - Very poor</option></select></div>
  <div class="field"><label for="message">Feedback</label><textarea id="message" name="message" required maxlength="1000" placeholder="Share your feedback"></textarea></div>
  <div class="form-actions"><button class="btn btn-primary" type="submit">Send feedback</button></div>
  <p class="form-message" id="feedbackMessage" role="status"></p>
</form>
""";
        String script = """
document.getElementById('feedbackForm').addEventListener('submit',async e=>{
  e.preventDefault();const message=document.getElementById('feedbackMessage');message.textContent='Sending your feedback...';
  const payload=Object.fromEntries(new FormData(e.target).entries());
  try{
    const response=await fetch('/api/feedback',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    const result=await response.json();if(!response.ok)throw new Error(result.error||'Unable to send feedback');
    message.textContent='Thanks, we have received your feedback.';e.target.reset();
  }catch(error){message.textContent=error.message}
});
""";
        return pageHtml("Complaint feedback", content, script, true);
    }

    private static String pageHtml(String title, String content, String script, boolean authenticated) {
        String currentPage = activePage(content);
        String navLinks;
        if (authenticated) {
            navLinks = navLink("Services", "/", currentPage)
                    + navLink("File complaint", "/file", currentPage)
                    + navLink("Track complaint", "/track", currentPage)
                    + navLink("Saved complaints", "/history", currentPage)
                    + navLink("Complaint feedback", "/feedback", currentPage)
                    + "<a href=\"/logout\">Sign out</a>";
        } else {
            navLinks = navLink("Services", "/", currentPage)
                    + navLink("Sign in", "/login", currentPage)
                    + navLink("Create account", "/register", currentPage);
        }
        return """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>GramOne | __TITLE__</title>
  <style>
    :root{color-scheme:light;--saffron:#FF9933;--green:#138808;--green-hover:#0F6E06;--green-ink:#0D6A05;--green-soft:#E3F2E1;--navy:#000080;--navy-ink:#0C1B5E;--navy-soft:#E8EBF8;--saffron-soft:#FFF4E6;--saffron-line:#F5C98E;--bg:#FFFFFF;--surface:#FFFFFF;--surface-2:#FBFAF6;--line:#E2DCCD;--text:#111111;--muted:#4D5562;--danger:#B3261E;--shadow:0 1px 2px rgba(12,27,94,.06),0 8px 24px rgba(12,27,94,.07);--flag:linear-gradient(#FF9933 0 14px,#FFFFFF 14px calc(100% - 14px),#138808 calc(100% - 14px) 100%)}
    *{box-sizing:border-box}
    html{background:#FFFFFF;scroll-behavior:smooth}
    .background-chakra{position:fixed;left:50%;top:45%;width:min(640px,110vw);aspect-ratio:1;z-index:0;pointer-events:none;transform:translate(-50%,-50%);transform-origin:center}
    .background-chakra svg{display:block;width:100%;height:100%;fill:none;stroke:#EEF0F8;stroke-width:3}
    .background-chakra .chakra-rim{stroke-width:5}
    .background-chakra .chakra-hub{fill:#EEF0F8;stroke:none}
    .background-chakra.is-rotating{animation:background-chakra-spin 1.15s cubic-bezier(.2,.7,.2,1) both}
    @keyframes background-chakra-spin{from{transform:translate(-50%,-50%) rotate(0deg)}to{transform:translate(-50%,-50%) rotate(360deg)}}
    nav,main,footer{position:relative;z-index:1}
    body{margin:0;background:transparent;color:var(--text);font-family:Inter,"Segoe UI",Arial,sans-serif;line-height:1.5;min-height:100vh;display:flex;flex-direction:column;-webkit-font-smoothing:antialiased}
    :focus-visible{outline:3px solid var(--green);outline-offset:2px;border-radius:4px}
    nav{position:relative;background:var(--flag);box-shadow:0 2px 0 rgba(0,0,0,.04)}
    .nav-inner{max-width:1080px;margin:auto;padding:30px 24px;display:flex;align-items:center;justify-content:space-between;gap:24px}
    .brand{display:flex;align-items:center;gap:12px;text-decoration:none;color:#000;font-weight:800;font-size:19px;letter-spacing:-.4px}
    .brand-mark{width:38px;height:38px;flex:none;border-radius:50%;background:url("data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 200 200'><g fill='none' stroke='%23000080' stroke-width='3'><circle cx='100' cy='100' r='72' stroke-width='5'/><circle cx='100' cy='100' r='14' fill='%23000080'/><path d='M100 100L100 28M100 100L118.6 30.5M100 100L136 37.6M100 100L150.9 49.1M100 100L162.4 64M100 100L169.5 81.4M100 100L172 100M100 100L169.5 118.6M100 100L162.4 136M100 100L150.9 150.9M100 100L136 162.4M100 100L118.6 169.5M100 100L100 172M100 100L81.4 169.5M100 100L64 162.4M100 100L49.1 150.9M100 100L37.6 136M100 100L30.5 118.6M100 100L28 100M100 100L30.5 81.4M100 100L37.6 64M100 100L49.1 49.1M100 100L64 37.6M100 100L81.4 30.5'/></g></svg>") center/26px 26px no-repeat,linear-gradient(#FF9933 0 33.33%,#FFFFFF 33.33% 66.66%,#138808 66.66% 100%);box-shadow:0 0 0 1px rgba(0,0,0,.12)}
    .nav-links{display:flex;gap:6px;align-items:center}
    .nav-links a{padding:9px 13px;color:#000;text-decoration:none;font-size:13px;font-weight:700;border-radius:999px;transition:background .15s}
    .nav-links a:hover{background:var(--saffron-soft)}
    .nav-links a.active{background:var(--saffron-soft);box-shadow:inset 0 -3px 0 var(--green)}
    .nav-links a[href="/logout"]{border:1px solid #000}
    main{flex:1;width:100%;max-width:1080px;margin:0 auto;padding:56px 24px 88px}
    .page-heading{margin-bottom:32px}
    .eyebrow{display:inline-block;padding:12px 18px;line-height:1.2;font-size:12px;letter-spacing:1.8px;color:#000;font-weight:800;text-transform:uppercase;background:linear-gradient(#FF9933,#FF9933) top/100% 33.34% no-repeat,linear-gradient(#138808,#138808) bottom/100% 33.34% no-repeat,#FFFFFF;border:1px solid rgba(0,0,0,.18);border-radius:6px;box-shadow:0 2px 6px rgba(0,0,0,.08)}
    .page-heading h1{font-size:clamp(30px,4.6vw,42px);letter-spacing:-1.2px;line-height:1.15;color:var(--navy-ink);margin:10px 0 8px}
    .page-heading p{color:var(--muted);margin:0;font-size:15px;line-height:1.6;max-width:560px}
    .service-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}
    .service-card{position:relative;overflow:hidden;display:flex;flex-direction:column;min-height:230px;padding:30px 24px 22px;background:var(--surface);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow);text-decoration:none;color:var(--text);transition:transform .18s,box-shadow .18s,border-color .18s}
    .service-card::before{content:"";position:absolute;left:0;right:0;top:0;height:6px;background:linear-gradient(90deg,#FF9933 0 33.33%,#FFFFFF 33.33% 66.66%,#138808 66.66% 100%)}
    .service-card:hover{transform:translateY(-3px);border-color:var(--navy-soft);box-shadow:0 14px 34px rgba(12,27,94,.14)}
    .service-number{align-self:flex-start;font-size:11px;font-weight:800;letter-spacing:1px;color:#000;background:var(--saffron-soft);padding:4px 10px;border-radius:999px}
    .service-card h2{font-size:20px;margin:22px 0 8px;color:var(--navy-ink);letter-spacing:-.3px}
    .service-card p{color:var(--muted);font-size:14px;line-height:1.6;margin:0}
    .card-arrow{margin-top:auto;padding-top:22px;color:var(--green-ink);font-size:13px;font-weight:800}
    .card-arrow b{display:inline-block;margin-left:4px;transition:transform .18s}
    .service-card:hover .card-arrow b{transform:translateX(4px)}
    .form-card{position:relative;max-width:660px;padding:28px;background:var(--surface);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow)}
    .form-card.compact{max-width:700px}
    .login-card{max-width:440px}
    .field{margin-bottom:18px}
    .field label{display:block;color:#000;font-size:12px;font-weight:700;margin-bottom:8px}
    .field input,.field select,.field textarea{width:100%;background:var(--surface-2);border:1px solid var(--line);border-radius:10px;color:var(--text);padding:12px 14px;font:inherit;font-size:14px;outline:none;transition:border-color .15s,box-shadow .15s}
    .field input::placeholder,.field textarea::placeholder{color:#6B7280;opacity:1}
    .field input:focus,.field select:focus,.field textarea:focus{border-color:var(--green);box-shadow:0 0 0 3px rgba(19,136,8,.18)}
    .field input[type=file]{padding:9px}
    .field input[type=file]::file-selector-button{margin-right:12px;background:var(--saffron-soft);border:1px solid var(--saffron-line);border-radius:8px;color:#000;padding:8px 12px;font-weight:700;cursor:pointer}
    .optional,.field-hint{color:var(--muted);font-size:11px;font-weight:400}
    .field-hint{display:block;margin-top:8px}
    .field textarea{height:116px;resize:vertical}
    .form-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
    .form-actions{display:flex;justify-content:flex-end;margin-top:6px}
    .btn{border:1px solid transparent;border-radius:10px;padding:12px 20px;font:inherit;font-size:14px;font-weight:800;cursor:pointer;transition:background .15s,transform .05s}
    .btn:active{transform:translateY(1px)}
    .btn-primary{background:var(--green);color:#fff;box-shadow:0 4px 12px rgba(19,136,8,.25)}
    .btn-primary:hover{background:var(--green-hover)}
    .input-action{display:flex;gap:10px}
    .input-action input{flex:1;min-width:0}
    .login-error{min-height:18px;color:var(--danger);font-size:13px;font-weight:600;margin:0}
    .demo-hint{display:grid;gap:4px;border:1px dashed var(--saffron-line);background:var(--saffron-soft);border-radius:10px;margin-top:20px;padding:14px;color:var(--muted);font-size:13px}
    .demo-hint strong{color:#000;margin-bottom:2px}
    .demo-hint code{color:#000;background:#FFFFFF;padding:1px 6px;border-radius:6px;font-family:Consolas,monospace;font-weight:700}
    .account-prompt{margin:18px 0 0;color:var(--muted);font-size:13px}
    .account-prompt a{color:var(--green-ink);font-weight:700}
    .result-card{background:var(--surface-2);border:1px solid var(--line);border-left:4px solid var(--green);border-radius:12px;padding:20px;color:var(--muted);font-size:14px;line-height:1.6}
    .result-card h2{font-size:18px;color:var(--navy-ink);margin:12px 0 6px}
    .result-card p{margin:0 0 4px}
    .result-card small{color:var(--muted)}
    .attachment-link{display:inline-block;margin-top:12px;color:var(--green-ink);font-weight:700;text-decoration:none;border-bottom:2px solid var(--saffron)}
    .status{display:inline-block;color:#000;background:var(--saffron-soft);border:1px solid var(--saffron-line);border-radius:999px;padding:4px 11px;font-size:11px;font-weight:800;letter-spacing:.3px}
    .form-message{min-height:20px;margin:14px 0 0;color:var(--green-ink);font-size:14px;font-weight:600}
    footer{background:var(--flag);color:#000;font-size:12px}
    .footer-inner{max-width:1080px;margin:auto;padding:32px 24px;display:flex;justify-content:center;text-align:center;flex-wrap:wrap;gap:8px;font-weight:700;letter-spacing:.2px}
    html{scroll-behavior:smooth}
    body{font-size:clamp(15px,.94rem + .15vw,16px)}
    main>*{animation:rise .55s cubic-bezier(.2,.7,.2,1) both}
    main>*:nth-child(2){animation-delay:.06s}
    main>*:nth-child(3){animation-delay:.12s}
    main>*:nth-child(4){animation-delay:.18s}
    .form-message:not(:empty),.login-error:not(:empty),.result-card{animation:rise .35s ease both}
    .nav-links a{position:relative}
    .nav-links a::after{content:"";position:absolute;left:14px;right:14px;bottom:4px;height:2px;border-radius:2px;background:var(--green);transform:scaleX(0);transform-origin:left;transition:transform .25s ease}
    .nav-links a:hover::after,.nav-links a.active::after{transform:scaleX(1)}
    .field input,.field select,.field textarea{transition:border-color .2s ease,box-shadow .2s ease,background-color .2s ease}
    .btn-primary{transition:background-color .2s ease,transform .15s ease,box-shadow .2s ease}
    .btn-primary:hover{box-shadow:0 6px 18px rgba(19,136,8,.3);transform:translateY(-1px)}
    .service-card,.form-card,.result-card{transition:transform .25s ease,box-shadow .25s ease,border-color .25s ease}
    .page-heading h1{letter-spacing:-.02em}
    .page-heading p{text-wrap:pretty}
    @keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
    @media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
    .check-row{margin:4px 0 20px}.check{display:flex;align-items:center;gap:10px;color:#000;font-size:14px;font-weight:600;cursor:pointer}.check input{width:18px;height:18px;accent-color:var(--green);margin:0}
    .btn-ghost{background:transparent;color:#000;border:1px solid var(--line)}.btn-ghost:hover{background:var(--saffron-soft)}
    .history-row{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:16px 0;border-bottom:1px solid var(--line)}.history-row:last-child{border-bottom:0}.history-row strong{display:block;color:var(--navy-ink);font-size:15px}.history-row small{color:var(--muted);font-size:13px}.history-actions{display:flex;gap:8px;flex:none}
    .geo-row{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:-4px 0 20px}
    .loc-line{margin:14px 0 0;color:var(--muted);font-size:13px}
    .history-row>div:first-child{flex:1;min-width:0}
    .progress{list-style:none;margin:20px 0 4px;padding:0;display:grid;grid-template-columns:repeat(4,1fr)}
    .progress li{position:relative;text-align:center;font-size:12px;color:var(--muted);font-weight:600;line-height:1.3}
    .progress li::before{content:"";position:absolute;top:13px;left:-50%;right:50%;height:3px;background:var(--line);z-index:0}
    .progress li:first-child::before{display:none}
    .progress li.done::before,.progress li.current::before{background:var(--green)}
    .progress .dot{position:relative;z-index:1;display:grid;place-items:center;width:28px;height:28px;margin:0 auto 8px;border-radius:50%;background:#fff;border:2px solid var(--line);color:var(--muted);font-weight:800;font-size:12px}
    .progress li.done .dot{background:var(--green);border-color:var(--green);color:#fff}
    .progress li.current .dot{border-color:var(--saffron);box-shadow:0 0 0 4px var(--saffron-soft);color:#000}
    .progress li.done{color:var(--green-ink)}.progress li.current{color:#000;font-weight:800}
    .progress .lbl{display:block;padding:0 4px}
    .crowd{position:fixed;inset:0;pointer-events:none;z-index:-1;overflow:hidden}
    .figure{position:absolute;aspect-ratio:60/160;opacity:.28;transform-origin:50% 100%;will-change:transform}
    .figure svg{display:block;width:100%;height:100%;fill:currentColor}
    @media(max-width:720px){.nav-inner{flex-direction:column;align-items:flex-start;gap:12px;padding:20px 16px}.nav-links{width:100%;overflow-x:auto;padding-bottom:2px}.nav-links a{white-space:nowrap;padding:8px 12px;font-size:12px}main{padding:36px 16px 60px}.service-grid{grid-template-columns:1fr}.service-card{min-height:auto}.form-card{padding:20px}.form-grid{grid-template-columns:1fr;gap:0}.input-action{flex-direction:column}.form-actions .btn,.input-action .btn{width:100%}}
  </style>
</head>
<body>
  <div class="background-chakra" id="backgroundChakra" aria-hidden="true">
    <svg viewBox="0 0 200 200" focusable="false">
      <g>
        <circle class="chakra-rim" cx="100" cy="100" r="72"/>
        <circle class="chakra-hub" cx="100" cy="100" r="14"/>
        <path d="M100 100L100 28M100 100L118.6 30.5M100 100L136 37.6M100 100L150.9 49.1M100 100L162.4 64M100 100L169.5 81.4M100 100L172 100M100 100L169.5 118.6M100 100L162.4 136M100 100L150.9 150.9M100 100L136 162.4M100 100L118.6 169.5M100 100L100 172M100 100L81.4 169.5M100 100L64 162.4M100 100L49.1 150.9M100 100L37.6 136M100 100L30.5 118.6M100 100L28 100M100 100L30.5 81.4M100 100L37.6 64M100 100L49.1 49.1M100 100L64 37.6M100 100L81.4 30.5"/>
      </g>
    </svg>
  </div>
  <div class="crowd" id="crowd" aria-hidden="true"></div>
  <nav><div class="nav-inner">
    <a class="brand" href="/"><span class="brand-mark" aria-hidden="true"></span><span>GramOne</span></a>
    <div class="nav-links">__NAV_LINKS__</div>
  </div></nav>
  <main>__CONTENT__</main>
  <footer><div class="footer-inner">GramOne · Gram Panchayat services</div></footer>
  <script>__SCRIPT__</script>
  <script>
(function(){
  var chakra=document.getElementById('backgroundChakra');
  if(!chakra||!window.matchMedia||window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var hovering=false;
  function checkChakraHover(event){
    var size=Math.min(640,window.innerWidth*1.1);
    var dx=event.clientX-window.innerWidth/2;
    var dy=event.clientY-window.innerHeight*0.45;
    var inside=Math.hypot(dx,dy)<=size*0.37;
    if(inside&&!hovering){
      chakra.classList.remove('is-rotating');
      void chakra.offsetWidth;
      chakra.classList.add('is-rotating');
    }
    hovering=inside;
  }
  window.addEventListener('pointermove',checkChakraHover,{passive:true});
  window.addEventListener('pointerleave',function(){hovering=false});
})();
  </script>
  <script>
(function(){
  var box=document.getElementById('crowd');
  if(!box||!window.requestAnimationFrame) return;
  var SVG='<svg viewBox="0 0 60 160" aria-hidden="true"><circle cx="30" cy="16" r="13"/><path d="M20 34 L40 34 L43 96 L17 96 Z"/><path d="M19 36 L11 90 L17 92 L25 42 Z"/><path d="M41 36 L49 90 L43 92 L35 42 Z"/><path d="M18 94 L28 94 L27 159 L20 159 Z"/><path d="M32 94 L42 94 L40 159 L33 159 Z"/></svg>';
  var palette=['#FF9933','#138808','#000080','#FFB366','#2BA84A','#4B4BC4'];
  var reduce=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var narrow=window.innerWidth<720;
  var count=narrow?12:24;
  var cols=narrow?3:6, rows=Math.ceil(count/cols);
  var figs=[];
  for(var i=0;i<count;i++){
    var el=document.createElement('div');
    el.className='figure';
    var col=i%cols, row=Math.floor(i/cols);
    el.style.left=((col+0.15+Math.random()*0.7)/cols*100)+'%';
    el.style.top=((row+0.15+Math.random()*0.7)/rows*100)+'%';
    el.style.height=((narrow?6:8)+Math.random()*(narrow?4:5))+'vh';
    el.style.color=palette[i%palette.length];
    el.innerHTML=SVG;
    box.appendChild(el);
    figs.push({el:el,bx:0,by:0,rad:80,x:0,y:0,r:0,ph:Math.random()*6});
  }
  var mx=-9999,my=-9999;
  function measure(){
    figs.forEach(function(f){
      f.el.style.transform='none';
      var r=f.el.getBoundingClientRect();
      f.bx=r.left+r.width/2; f.by=r.top+r.height/2;
      f.rad=Math.max(90,r.height*0.9);
    });
  }
  measure();
  window.addEventListener('resize',measure);
  window.addEventListener('load',measure);
  window.addEventListener('pointermove',function(e){mx=e.clientX;my=e.clientY;},{passive:true});
  document.addEventListener('pointerout',function(e){if(!e.relatedTarget){mx=-9999;my=-9999;}});
  if(reduce) return;
  var t0=performance.now();
  function frame(now){
    var t=now-t0;
    for(var i=0;i<figs.length;i++){
      var f=figs[i];
      var dx=f.bx-mx, dy=f.by-my, d=Math.sqrt(dx*dx+dy*dy);
      var tx=0,ty=0,tr=0;
      if(d<f.rad){
        var s=1-d/f.rad, side=dx>=0?1:-1;
        tx=side*s*22; ty=-s*8; tr=side*s*4;
      }
      f.x+=(tx-f.x)*0.06; f.y+=(ty-f.y)*0.06; f.r+=(tr-f.r)*0.06;
      var sway=Math.sin(t/1800+f.ph)*0.5;
      f.el.style.transform='translate('+f.x.toFixed(1)+'px,'+f.y.toFixed(1)+'px) rotate('+(f.r+sway).toFixed(2)+'deg)';
    }
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
})();
  </script>
</body>
</html>
"""
        .replace("__TITLE__", title)
        .replace("__NAV_LINKS__", navLinks)
        .replace("__CONTENT__", content)
        .replace("__SCRIPT__", script);
    }

    private static String navLink(String label, String path, String currentPage) {
        return "<a" + (path.equals(currentPage) ? " class=\"active\"" : "")
                + " href=\"" + path + "\">" + label + "</a>";
    }

    private static String activePage(String content) {
        if (content.contains("ACCOUNT ACCESS")) return content.contains("Create account") ? "/register" : "/login";
        if (content.contains("SAVED COMPLAINTS")) return "/history";
        if (content.contains("SERVICE 01")) return "/file";
        if (content.contains("SERVICE 02")) return "/track";
        if (content.contains("SERVICE 03")) return "/feedback";
        return "/";
    }
}
