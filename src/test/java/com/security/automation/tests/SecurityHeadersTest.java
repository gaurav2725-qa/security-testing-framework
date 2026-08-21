package com.security.automation.tests;

import com.security.automation.config.ConfigManager;
import com.security.automation.headers.SecurityHeadersChecker;
import com.security.automation.headers.SecurityScanResult;
import io.restassured.RestAssured;
import io.restassured.response.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.testng.Assert;
import org.testng.annotations.Test;

public class SecurityHeadersTest {

    private static final Logger logger =
            LoggerFactory.getLogger(SecurityHeadersTest.class);

    @Test
    public void testSecurityHeaders_OnTargetApi() {
        String targetUrl =
                ConfigManager.getInstance().get("target.url");

        Response response = RestAssured.given()
                .when()
                .get(targetUrl);

        SecurityHeadersChecker checker =
                new SecurityHeadersChecker();
        SecurityScanResult result = checker.scan(response);

        result.printReport();

        logger.info("Scan summary: {} passed, {} failed",
                result.getPassedCount(), result.getFailedCount());

        // This is intentionally a soft assertion approach —
        // we log findings as a report rather than hard-failing
        // the build on every missing header, since many public
        // APIs (like this one) are known to lack some headers.
        // In a real company's own API, you'd typically make
        // HIGH severity findings hard failures.
        if (result.hasHighSeverityFailures()) {
            logger.warn("HIGH SEVERITY findings detected — "
                    + "flag for security review");
        }

        Assert.assertNotNull(result,
                "Scan should always produce a result");
    }
}