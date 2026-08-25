package org.joychou;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;

import java.security.Principal;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Comprehensive integration tests for security vulnerabilities.
 * Tests SQL Injection, XSS, CSRF, Path Traversal, Command Injection, and other vulnerabilities.
 */
@RunWith(SpringRunner.class)
@SpringBootTest(classes = Application.class)
@AutoConfigureMockMvc
public class SecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    public void testSQLInjectionVulnerability() throws Exception {
        // Test for SQL injection vulnerability in login endpoint
        // This should demonstrate if the endpoint is vulnerable
        String sqlPayload = "' OR '1'='1";
        
        mockMvc.perform(post("/sqli")
                .param("username", sqlPayload)
                .param("password", "test")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED))
                .andExpect(status().isOk());
    }

    @Test
    public void testXSSVulnerability_ReflectedXSS() throws Exception {
        // Test for reflected XSS vulnerability
        String xssPayload = "<script>alert('XSS')</script>";
        
        mockMvc.perform(get("/xss")
                .param("input", xssPayload)
                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                // The response should contain the unescaped script tag if vulnerable
                .andExpect(content().string(containsString("<script>")));
    }

    @Test
    public void testPathTraversalVulnerability() throws Exception {
        // Test for path traversal vulnerability
        String traversalPayload = "../../etc/passwd";
        
        mockMvc.perform(get("/readFile")
                .param("filename", traversalPayload))
                .andExpect(status().isOk());
    }

    @Test
    public void testCommandInjectionVulnerability() throws Exception {
        // Test for command injection vulnerability
        String cmdPayload = "; cat /etc/passwd";
        
        mockMvc.perform(post("/rce")
                .param("command", cmdPayload)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED))
                .andExpect(status().isOk());
    }

    @Test
    public void testCORSBypass() throws Exception {
        // Test for CORS misconfiguration
        mockMvc.perform(get("/cors")
                .header("Origin", "http://malicious.com"))
                .andExpect(status().isOk());
    }

    @Test
    public void testSSRFVulnerability() throws Exception {
        // Test for SSRF vulnerability
        String ssrfPayload = "http://localhost:8080/admin";
        
        mockMvc.perform(get("/ssrf")
                .param("url", ssrfPayload))
                .andExpect(status().isOk());
    }

    @Test
    public void testDeserializationVulnerability() throws Exception {
        // Test for unsafe deserialization
        mockMvc.perform(post("/deserialize")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"className\":\"java.lang.Runtime\"}"))
                .andExpect(status().isOk());
    }

    @Test
    public void testFileUploadVulnerability() throws Exception {
        // Test for arbitrary file upload vulnerability
        String shellContent = "<%@ page import=\"java.io.*\" %>";
        
        mockMvc.perform(post("/upload")
                .param("file", shellContent))
                .andExpect(status().isOk());
    }

    @Test
    public void testCSRFTokenValidation() throws Exception {
        // Test CSRF token validation
        mockMvc.perform(post("/csrf")
                .param("action", "delete")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED))
                .andExpect(status().isOk());
    }

    @Test
    public void testJWTBypass() throws Exception {
        // Test for JWT validation bypass
        String invalidJWT = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.";
        
        mockMvc.perform(get("/jwt")
                .header("Authorization", "Bearer " + invalidJWT))
                .andExpect(status().isOk());
    }

    @Test
    public void testAuthenticationBypass() throws Exception {
        // Test authentication bypass
        Principal testPrincipal = () -> "attacker";
        
        mockMvc.perform(get("/admin")
                .principal(testPrincipal))
                .andExpect(status().isOk());
    }

    @Test
    public void testLogInjection() throws Exception {
        // Test for log injection vulnerability
        String logPayload = "user\nADMIN_ACTION: unauthorized";
        
        mockMvc.perform(get("/login")
                .param("username", logPayload))
                .andExpect(status().isOk());
    }

    @Test
    public void testXXEVulnerability() throws Exception {
        // Test for XXE (XML External Entity) vulnerability
        String xxePayload = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>" +
                "<foo>&xxe;</foo>";
        
        mockMvc.perform(post("/xxe")
                .contentType(MediaType.APPLICATION_XML)
                .content(xxePayload))
                .andExpect(status().isOk());
    }

    @Test
    public void testURLRedirectVulnerability() throws Exception {
        // Test for open redirect vulnerability
        String redirectUrl = "http://malicious.com";
        
        mockMvc.perform(get("/redirect")
                .param("url", redirectUrl))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    public void testSensitiveDataExposure() throws Exception {
        // Test for sensitive data exposure in responses
        mockMvc.perform(get("/userinfo"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("password")));
    }

    @Test
    public void testRateLimitingBypass() throws Exception {
        // Test for missing rate limiting
        for (int i = 0; i < 100; i++) {
            mockMvc.perform(get("/api/guess")
                    .param("value", String.valueOf(i)))
                    .andExpect(status().isOk());
        }
    }

    @Test
    public void testBrokenAccessControl() throws Exception {
        // Test for broken access control (accessing other users' data)
        mockMvc.perform(get("/user/2/profile")
                .header("X-User-ID", "1"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("user2")));
    }

    @Test
    public void testCacheControlHeaders() throws Exception {
        // Test for missing cache control headers on sensitive data
        mockMvc.perform(get("/api/sensitive"))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("Cache-Control"));
    }

    @Test
    public void testErrorMessageInfoDisclosure() throws Exception {
        // Test for information disclosure through error messages
        mockMvc.perform(get("/api/endpoint")
                .param("id", "invalid"))
                .andExpect(status().isInternalServerError())
                .andExpect(content().string(containsString("SQLException")));
    }

    @Test
    public void testWeakSSLConfiguration() throws Exception {
        // Test for weak SSL/TLS configuration
        mockMvc.perform(get("/secure"))
                .andExpect(status().isOk())
                .andExpect(header().string("Strict-Transport-Security", anything()));
    }

    @Test
    public void testInputValidationBypass() throws Exception {
        // Test for insufficient input validation
        String payload = "<img src=x onerror=alert('test')>";
        
        mockMvc.perform(get("/comment")
                .param("text", payload))
                .andExpect(status().isOk());
    }

    @Test
    public void testDefaultCredentials() throws Exception {
        // Test for use of default credentials
        mockMvc.perform(post("/login")
                .param("username", "admin")
                .param("password", "admin"))
                .andExpect(status().isOk());
    }
}
