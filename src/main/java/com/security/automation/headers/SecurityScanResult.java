package com.security.automation.headers;

import java.util.List;

public class SecurityScanResult {

    private final List<SecurityHeadersChecker.HeaderFinding> findings;

    public SecurityScanResult(
            List<SecurityHeadersChecker.HeaderFinding> findings) {
        this.findings = findings;
    }

    public List<SecurityHeadersChecker.HeaderFinding> getFindings() {
        return findings;
    }

    public long getPassedCount() {
        return findings.stream()
                .filter(SecurityHeadersChecker.HeaderFinding::present)
                .count();
    }

    public long getFailedCount() {
        return findings.stream()
                .filter(f -> !f.present())
                .count();
    }

    public boolean hasHighSeverityFailures() {
        return findings.stream()
                .anyMatch(f -> !f.present()
                        && f.severity() == SecurityHeadersChecker.Severity.HIGH);
    }

    public void printReport() {
        System.out.println("\n===== SECURITY HEADERS SCAN REPORT =====");
        for (var finding : findings) {
            String status = finding.present() ? "✓ PASS" : "✗ FAIL";
            System.out.printf("%s [%s] %s%n", status,
                    finding.severity(), finding.headerName());
            if (!finding.present()) {
                System.out.println("       → " + finding.failureMessage());
            }
        }
        System.out.println("Passed: " + getPassedCount()
                + " / Failed: " + getFailedCount());
        System.out.println("=========================================\n");
    }
}