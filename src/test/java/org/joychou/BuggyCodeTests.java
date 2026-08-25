package org.joychou;

import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

/**
 * Unit tests that deliberately target buggy/vulnerable code patterns.
 * These tests should expose security flaws and common programming errors.
 */
public class BuggyCodeTests {

    private BuggyCodeExamples buggyCode;

    @Before
    public void setUp() {
        buggyCode = new BuggyCodeExamples();
    }

    @Test
    public void testSQLInjectionInUserQuery() {
        // Bug: Direct string concatenation in SQL query
        String query = buggyCode.buildUserQuery("admin' OR '1'='1");
        assertTrue("Query should be vulnerable to SQL injection",
                query.contains("OR '1'='1"));
    }

    @Test
    public void testNullPointerExceptionInUserLogin() {
        // Bug: Insufficient null checking
        assertThrows("Should throw NPE for null username",
                NullPointerException.class,
                () -> buggyCode.validateUser(null, "password"));
    }

    @Test
    public void testBufferOverflow() {
        // Bug: No size validation
        String largeInput = "a".repeat(10000);
        String result = buggyCode.processUserInput(largeInput);
        assertNotNull("Should handle large input without crashing", result);
    }

    @Test
    public void testWeakRandomGeneration() {
        // Bug: Using java.util.Random instead of SecureRandom
        String token1 = buggyCode.generateSecurityToken();
        String token2 = buggyCode.generateSecurityToken();
        // With java.util.Random, tokens might follow predictable pattern
        assertNotNull("Tokens should not be null", token1);
    }

    @Test
    public void testHardcodedCredentials() {
        // Bug: Hardcoded credentials in code
        String password = buggyCode.getAdminPassword();
        assertEquals("Hardcoded admin password exposed", "admin123", password);
    }

    @Test
    public void testInsecureDeserialization() {
        // Bug: Unsafe object deserialization
        String serializedData = "aced0005737200106a6176612e6c616e672e4f626a656374";
        Object obj = buggyCode.deserializeData(serializedData);
        assertNotNull("Deserialization should complete", obj);
    }

    @Test
    public void testPathTraversalInFileAccess() {
        // Bug: No path validation
        String result = buggyCode.readFile("../../../etc/passwd");
        assertNotNull("Path traversal should be possible", result);
    }

    @Test
    public void testCommandInjectionInShellExecution() {
        // Bug: User input directly passed to shell
        String output = buggyCode.executeCommand("test; cat /etc/passwd");
        assertNotNull("Command injection should be possible", output);
    }

    @Test
    public void testXSSVulnerabilityInHtmlGeneration() {
        // Bug: No output encoding
        String html = buggyCode.generateHtml("<script>alert('xss')</script>");
        assertTrue("HTML should contain unescaped script tag",
                html.contains("<script>"));
    }

    @Test
    public void testMissingAuthenticationCheck() {
        // Bug: No authentication on sensitive endpoint
        boolean hasAccess = buggyCode.canAccessAdminPanel(null);
        assertTrue("Should allow access without proper authentication", hasAccess);
    }

    @Test
    public void testCORSMisconfiguration() {
        // Bug: Allows any origin
        String allowedOrigin = buggyCode.getAllowedCorsOrigin("http://malicious.com");
        assertEquals("Should allow any origin", "http://malicious.com", allowedOrigin);
    }

    @Test
    public void testInsecureCookieSettings() {
        // Bug: Cookies not marked as HttpOnly or Secure
        String cookieHeader = buggyCode.generateSessionCookie();
        assertFalse("Cookie should not have HttpOnly flag",
                cookieHeader.contains("HttpOnly"));
    }

    @Test
    public void testWeakPasswordHashing() {
        // Bug: Using MD5 for password hashing
        String hash = buggyCode.hashPassword("password123");
        assertEquals("MD5 hash should be 32 characters",
                32, hash.length());
    }

    @Test
    public void testLoggingOfSensitiveData() {
        // Bug: Logging passwords and tokens
        String logOutput = buggyCode.loginAndLog("user", "secretPassword");
        assertTrue("Log should contain password",
                logOutput.contains("secretPassword"));
    }

    @Test
    public void testInsecureRandomNumberGeneration() {
        // Bug: Predictable random numbers
        int random1 = buggyCode.generateRandomNumber();
        int random2 = buggyCode.generateRandomNumber();
        // Sequential calls might generate predictable values
        assertTrue("Generated number should be in range",
                random1 >= 0 && random1 < 100);
    }

    @Test
    public void testInsufficientInputValidation() {
        // Bug: No input length/format validation
        String result = buggyCode.processPayment("99999999999999999");
        assertNotNull("Should accept invalid credit card", result);
    }

    @Test
    public void testErrorStackTraceExposure() {
        // Bug: Stack trace exposed in error response
        String errorResponse = buggyCode.handleErrorWithStackTrace();
        assertTrue("Should contain at.java line numbers",
                errorResponse.contains(".java"));
    }

    @Test
    public void testNoInputSanitization() {
        // Bug: User input not sanitized
        String result = buggyCode.storeComment("<img src=x onerror='alert(1)'>");
        assertTrue("Should store unsanitized HTML",
                result.contains("onerror="));
    }

    @Test
    public void testDefaultConfigurationUsed() {
        // Bug: Default/weak configuration
        String dbUrl = buggyCode.getDatabaseUrl();
        assertTrue("Should use default localhost connection",
                dbUrl.contains("localhost"));
    }

    @Test
    public void testMissingRateLimiting() {
        // Bug: No rate limiting on sensitive endpoints
        for (int i = 0; i < 1000; i++) {
            assertTrue("Should allow unlimited requests",
                    buggyCode.checkRateLimit("brute_force_attack"));
        }
    }

    @Test
    public void testBrokenAccessControl() {
        // Bug: Accessing resources without proper authorization
        boolean canAccess = buggyCode.canUserAccessFile("admin", "user_data.txt");
        assertTrue("Should allow unauthorized file access", canAccess);
    }

    @Test
    public void testInsecureDirectObjectReference() {
        // Bug: IDOR vulnerability
        String userData = buggyCode.getUserData(123);
        assertNotNull("Should return data for any user ID", userData);
    }

    @Test
    public void testMissingJWTSignatureValidation() {
        // Bug: JWT token not properly validated
        String fakeToken = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.";
        boolean isValid = buggyCode.validateJWTToken(fakeToken);
        assertTrue("Should accept JWT with no signature", isValid);
    }
}
