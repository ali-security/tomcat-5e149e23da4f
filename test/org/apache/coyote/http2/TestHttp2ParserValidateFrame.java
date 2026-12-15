/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.lang.reflect.Proxy;

import org.junit.Assert;
import org.junit.Test;

/*
 * During initial connection processing the parser expects a SETTINGS frame. A frame of a different type that is also
 * invalid at the connection level (e.g. oversized) must trigger a ConnectionException so that the connection is closed
 * rather than a StreamException that leaves the connection (and its resources) open.
 */
public class TestHttp2ParserValidateFrame {

    private static final int MAX_FRAME_SIZE = 16384;


    private static Http2Parser createParser() {
        ClassLoader cl = TestHttp2ParserValidateFrame.class.getClassLoader();
        Http2Parser.Input input = (Http2Parser.Input) Proxy.newProxyInstance(cl,
                new Class<?>[] { Http2Parser.Input.class }, (proxy, method, args) -> {
                    if ("getMaxFrameSize".equals(method.getName())) {
                        return Integer.valueOf(MAX_FRAME_SIZE);
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
        Http2Parser.Output output = (Http2Parser.Output) Proxy.newProxyInstance(cl,
                new Class<?>[] { Http2Parser.Output.class }, (proxy, method, args) -> {
                    throw new UnsupportedOperationException(method.getName());
                });
        return new Http2Parser("test", input, output);
    }


    @Test
    public void testOversizedUnexpectedFrameIsConnectionError() throws Exception {
        Http2Parser parser = createParser();
        try {
            parser.validateFrame(FrameType.SETTINGS, FrameType.PING, 0, 0, 0xFFFFFF);
            Assert.fail("Expected ConnectionException");
        } catch (ConnectionException expected) {
            Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, expected.getError());
        }
    }


    @Test
    public void testOversizedUnexpectedHeadersFrameIsConnectionError() throws Exception {
        Http2Parser parser = createParser();
        try {
            parser.validateFrame(FrameType.SETTINGS, FrameType.HEADERS, 1, 0, MAX_FRAME_SIZE + 1);
            Assert.fail("Expected ConnectionException");
        } catch (ConnectionException expected) {
            Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, expected.getError());
        }
    }


    @Test
    public void testUnexpectedPingWithBadSizeIsConnectionError() throws Exception {
        Http2Parser parser = createParser();
        try {
            parser.validateFrame(FrameType.SETTINGS, FrameType.PING, 0, 0, 9);
            Assert.fail("Expected ConnectionException");
        } catch (ConnectionException expected) {
            Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, expected.getError());
        }
    }


    @Test
    public void testUnexpectedValidFrameIsStreamError() throws Exception {
        Http2Parser parser = createParser();
        try {
            parser.validateFrame(FrameType.SETTINGS, FrameType.PING, 0, 0, 8);
            Assert.fail("Expected StreamException");
        } catch (StreamException expected) {
            Assert.assertEquals(Http2Error.PROTOCOL_ERROR, expected.getError());
        }
    }


    @Test
    public void testExpectedFrameIsValid() throws Exception {
        Http2Parser parser = createParser();
        parser.validateFrame(FrameType.SETTINGS, FrameType.SETTINGS, 0, 0, 0);
    }
}
