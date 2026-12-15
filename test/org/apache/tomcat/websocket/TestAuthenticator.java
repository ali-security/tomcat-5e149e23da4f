/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.HexUtils;

/**
 * Tests for the websocket client {@link Authenticator}. Covers the security fix
 * for CVE-2026-42498 (the request method is incorporated into the digest) as
 * well as the requirement that the fix is backwards compatible with existing
 * {@link Authenticator} implementations.
 */
public class TestAuthenticator {

    private static final String USER = "user";
    private static final String PWD = "password";
    private static final String REALM = "test";
    private static final String NONCE = "abc123";

    /**
     * A third-party {@link Authenticator} that only implements the original
     * five argument {@code getAuthorization} method. It must continue to work
     * unchanged and the container must be able to invoke it through the newer
     * method that includes the request method.
     */
    private static class LegacyAuthenticator extends Authenticator {

        @Override
        public String getAuthorization(String requestUri, String authenticateHeader, String userName,
                String userPassword, String userRealm) throws AuthenticationException {
            return "legacy " + requestUri;
        }

        @Override
        public String getSchemeName() {
            return "legacy";
        }
    }


    @Test
    public void testLegacyAuthenticatorViaNewMethod() throws Exception {
        Authenticator auth = new LegacyAuthenticator();
        Assert.assertEquals("legacy /path",
                auth.getAuthorization("GET", "/path", "Legacy realm=\"test\"", USER, PWD, null));
    }


    @Test
    public void testBasicAuthenticatorIgnoresMethod() throws Exception {
        Authenticator auth = new BasicAuthenticator();
        String challenge = "Basic realm=\"test\"";
        String viaNew = auth.getAuthorization("CONNECT", "/path", challenge, USER, PWD, null);
        String viaOld = auth.getAuthorization("/path", challenge, USER, PWD, null);
        Assert.assertEquals(viaOld, viaNew);
        Assert.assertTrue(viaNew, viaNew.trim().startsWith("Basic "));
    }


    @Test
    public void testDigestAuthenticatorUsesConnectMethod() throws Exception {
        // Proxy authentication: the digest must be calculated for CONNECT
        doTestDigestMethod("CONNECT", "example.org:443");
    }


    @Test
    public void testDigestAuthenticatorUsesGetMethod() throws Exception {
        doTestDigestMethod("GET", "/path");
    }


    @Test
    public void testDigestAuthenticatorLegacyMethodUsesGet() throws Exception {
        String challenge = "Digest realm=\"" + REALM + "\",nonce=\"" + NONCE + "\",qop=\"auth\"";
        String header = new DigestAuthenticator().getAuthorization("/path", challenge, USER, PWD, null);
        Assert.assertEquals(expectedResponse(header, "GET", "/path"), extract(header, "response"));
    }


    @Test
    public void testDigestAuthenticatorOmitsNullOpaque() throws Exception {
        String challenge = "Digest realm=\"" + REALM + "\",nonce=\"" + NONCE + "\",qop=\"auth\"";
        String header = new DigestAuthenticator().getAuthorization("GET", "/path", challenge, USER, PWD, null);
        Assert.assertFalse(header, header.contains("opaque"));
    }


    private void doTestDigestMethod(String method, String uri) throws Exception {
        String challenge = "Digest realm=\"" + REALM + "\",nonce=\"" + NONCE + "\",qop=\"auth\"";
        String header = new DigestAuthenticator().getAuthorization(method, uri, challenge, USER, PWD, null);
        Assert.assertTrue(header.startsWith("Digest "));
        Assert.assertTrue(header, header.contains("uri=\"" + uri + "\""));
        // Pre-fix the method was hard-coded to GET so a CONNECT digest is wrong
        Assert.assertEquals(expectedResponse(header, method, uri), extract(header, "response"));
    }


    private static String expectedResponse(String header, String method, String uri) throws Exception {
        String cnonce = extract(header, "cnonce");
        String nc = extract(header, "nc");
        String ha1 = md5(USER + ":" + REALM + ":" + PWD);
        String ha2 = md5(method + ":" + uri);
        return md5(ha1 + ":" + NONCE + ":" + nc + ":" + cnonce + ":auth:" + ha2);
    }


    private static String extract(String header, String name) {
        Map<String,String> params = new DigestAuthenticator().parseAuthenticateHeader(header);
        String value = params.get(name);
        Assert.assertNotNull(name + " missing from " + header, value);
        return value;
    }


    private static String md5(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexUtils.toHexString(md.digest(input.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
