package com.security.automation.headers;

import io.restassured.response.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

public class SecurityHeadersChecker {

    private static final Logger logger =
            LoggerFactory.getLogger(SecurityHeadersChecker.class);

    public SecurityScanResult scan(Response response) {
        List<HeaderFinding> findings = new ArrayList<>();

        findings.add(checkHeader(response,
                "Strict-Transport-Security",
                "Missing HSTS header — site may be vulnerable "
                        + "to protocol downgrade attacks",
                Severity.HIGH));

        findings.add(checkHeader(response,
                "X-Content-Type-Options",
                "Missing X-Content-Type-Options — browser may "
                        + "MIME-sniff responses, enabling certain attacks",
                Severity.MEDIUM));

        findings.add(checkHeader(response,
                "X-Frame-Options",
                "Missing X-Frame-Options — site may be "
                        + "vulnerable to clickjacking",
                Severity.HIGH));

        findings.add(checkHeader(response,
                "Content-Security-Policy",
                "Missing CSP header — increases XSS attack "
                        + "surface significantly",
                Severity.HIGH));

        SecurityScanResult result =
                new SecurityScanResult(findings);
        logger.info("Security scan complete: {} findings, "
                        + "{} passed", findings.size(),
                result.getPassedCount());

        return result;
    }

    private HeaderFinding checkHeader(Response response,
                                      String headerName,
                                      String failureMessage,
                                      Severity severity) {
        String value = response.getHeader(headerName);
        boolean present = value != null && !value.isBlank();

        if (present) {
            logger.info("✓ {} present: {}", headerName, value);
        } else {
            logger.warn("✗ {} MISSING — {}", headerName,
                    failureMessage);
        }

        return new HeaderFinding(headerName, present,
                value, failureMessage, severity);
    }

    public enum Severity { HIGH, MEDIUM, LOW }

    public record HeaderFinding(String headerName,
                                boolean present,
                                String actualValue,
                                String failureMessage,
                                Severity severity) {}
}