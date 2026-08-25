package org.joychou;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Random;
import java.util.Base64;

/**
 * Collection of deliberately buggy/vulnerable code examples.
 * These demonstrate common security flaws and are used for testing.
 * WARNING: DO NOT USE IN PRODUCTION - For educational purposes only.
 */
public class BuggyCodeExamples {

    /**
     * Bug #1: SQL Injection vulnerability
     * Direct string concatenation in SQL query without parameterization
     */
    public String buildUserQuery(String username) {
        return "SELECT * FROM users WHERE username = '" + username + "'";
    }

    /**
     * Bug #2: Null Pointer Exception - Missing null check
     */
    public void validateUser(String username, String password) {
        if (username.isEmpty()) {  // NPE if username is null
            throw new IllegalArgumentException("Username cannot be empty");
        }
    }

    /**
     * Bug #3: No buffer size validation
     */
    public String processUserInput(String input) {
        byte[] buffer = new byte[input.length()];
        return "Processed: " + input.substring(0, Math.min(100, input.length()));
    }

    /**
     * Bug #4: Weak Random Number Generation
     * Using java.util.Random instead of SecureRandom
     */
    public String generateSecurityToken() {
        Random random = new Random();
        long token = random.nextLong();
        return Long.toHexString(token);
    }

    /**
     * Bug #5: Hardcoded Credentials
     */
    public String getAdminPassword() {
        return "admin123";  // HARDCODED PASSWORD!
    }

    /**
     * Bug #6: Unsafe Deserialization
     */
    public Object deserializeData(String serializedData) {
        try {
            byte[] decodedData = Base64.getDecoder().decode(serializedData);
            ByteArrayInputStream bais = new ByteArrayInputStream(decodedData);
            ObjectInputStream ois = new ObjectInputStream(bais);
            return ois.readObject();  // UNSAFE - Can deserialize arbitrary objects
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Bug #7: Path Traversal vulnerability
     * No validation of file path
     */
    public String readFile(String filename) {
        try {
            BufferedReader reader = new BufferedReader(new FileReader(filename));
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                content.append(line).append("\n");
            }
            reader.close();
            return content.toString();
        } catch (IOException e) {
            return "File not found";
        }
    }

    /**
     * Bug #8: Command Injection
     * User input directly passed to shell
     */
    public String executeCommand(String command) {
        try {
            Process process = Runtime.getRuntime().exec(command);  // VULNERABLE
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()));
            StringBuilder output = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            return output.toString();
        } catch (IOException e) {
            return "Error: " + e.getMessage();
        }
    }

    /**
     * Bug #9: XSS Vulnerability - No output encoding
     */
    public String generateHtml(String userInput) {
        return "<html><body><h1>User Input:</h1><p>" + userInput + "</p></body></html>";
    }

    /**
     * Bug #10: Missing Authentication Check
     */
    public boolean canAccessAdminPanel(String user) {
        return true;  // ALWAYS ALLOWS ACCESS!
    }

    /**
     * Bug #11: CORS Misconfiguration
     */
    public String getAllowedCorsOrigin(String origin) {
        return origin;  // ALLOWS ANY ORIGIN!
    }

    /**
     * Bug #12: Insecure Cookie Settings
     */
    public String generateSessionCookie() {
        return "SESSIONID=abc123; Path=/";  // No HttpOnly or Secure flags
    }

    /**
     * Bug #13: Weak Password Hashing (MD5)
     */
    public String hashPassword(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");  // WEAK HASH
            byte[] messageDigest = md.digest(password.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : messageDigest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * Bug #14: Logging Sensitive Data
     */
    public String loginAndLog(String username, String password) {
        String logMessage = "User: " + username + ", Password: " + password;
        System.out.println(logMessage);  // LOGS PASSWORD!
        return logMessage;
    }

    /**
     * Bug #15: Insecure Random Number Generation
     */
    public int generateRandomNumber() {
        Random random = new Random();
        return random.nextInt(100);  // PREDICTABLE
    }

    /**
     * Bug #16: Insufficient Input Validation
     */
    public String processPayment(String creditCard) {
        return "Payment processed for: " + creditCard;  // NO VALIDATION
    }

    /**
     * Bug #17: Error Stack Trace Exposure
     */
    public String handleErrorWithStackTrace() {
        try {
            int x = 1 / 0;
        } catch (ArithmeticException e) {
            return "Error: " + e.toString() + "\n" + 
                   getStackTraceAsString(e);  // EXPOSES STACK TRACE
        }
        return "";
    }

    private String getStackTraceAsString(Exception e) {
        StringWriter sw = new StringWriter();
        e.printStackTrace(new PrintWriter(sw));
        return sw.toString();
    }

    /**
     * Bug #18: No Input Sanitization
     */
    public String storeComment(String comment) {
        return "Stored comment: " + comment;  // NO SANITIZATION
    }

    /**
     * Bug #19: Default Configuration
     */
    public String getDatabaseUrl() {
        return "jdbc:mysql://localhost:3306/defaultdb";  // DEFAULT CONFIG
    }

    /**
     * Bug #20: Missing Rate Limiting
     */
    public boolean checkRateLimit(String endpoint) {
        return true;  // NO RATE LIMITING
    }

    /**
     * Bug #21: Broken Access Control
     */
    public boolean canUserAccessFile(String username, String filename) {
        return true;  // ANYONE CAN ACCESS
    }

    /**
     * Bug #22: Insecure Direct Object Reference (IDOR)
     */
    public String getUserData(int userId) {
        return "Data for user: " + userId;  // RETURNS DATA FOR ANY USER ID
    }

    /**
     * Bug #23: Missing JWT Signature Validation
     */
    public boolean validateJWTToken(String token) {
        String[] parts = token.split("\\.");
        return parts.length == 3;  // ONLY CHECKS FORMAT, NOT SIGNATURE
    }

    /**
     * Bug #24: Information Disclosure
     */
    public String getDatabaseInfo() {
        return "Database: MySQL 8.0 on 192.168.1.100";  // EXPOSES SENSITIVE INFO
    }

    /**
     * Bug #25: No HTTPS Enforcement
     */
    public String getConnectionProtocol() {
        return "http://example.com";  // NO HTTPS ENFORCEMENT
    }
}
