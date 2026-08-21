package com.security.automation.tests;

import com.security.automation.config.ConfigManager;
import io.restassured.RestAssured;
import io.restassured.response.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.testng.Assert;
import org.testng.annotations.Test;

public class InfoDisclosureTest {

    private static final Logger logger =
            LoggerFactory.getLogger(InfoDisclosureTest.class);

    /**
     * Checks whether a non-existent endpoint leaks internal
     * details — stack traces, server versions, framework names —
     * in its error response. This is OWASP A05:2021 —
     * Security Misconfiguration territory.
     */
    @Test
    public void testNonExistentEndpoint_DoesNotLeakServerDetails() {
        String targetUrl =
                ConfigManager.getInstance().get("target.url");

        Response response = RestAssured.given()
                .when()
                .get(targetUrl + "/api/this-endpoint-does-not-exist-xyz123");

        String body = response.getBody().asString().toLowerCase();
        int statusCode = response.statusCode();

        logger.info("Non-existent endpoint returned status {}",
                statusCode);

        boolean leaksStackTrace = body.contains("stacktrace")
                || body.contains("at java.")
                || body.contains("exception in thread");

        boolean leaksServerVersion =
                response.getHeader("Server") != null
                        && response.getHeader("Server")
                        .matches(".*\\d+\\.\\d+.*");

        if (leaksStackTrace) {
            logger.warn("FINDING: Response body contains what "
                    + "appears to be a raw stack trace — "
                    + "information disclosure risk");
        }

        if (leaksServerVersion) {
            logger.warn("FINDING: Server header discloses "
                            + "version number: {}",
                    response.getHeader("Server"));
        }

        Assert.assertFalse(leaksStackTrace,
                "Error responses should never expose raw "
                        + "stack traces to clients");

        logger.info("Info disclosure check complete — "
                        + "stack trace leak: {}, version leak: {}",
                leaksStackTrace, leaksServerVersion);
    }
}