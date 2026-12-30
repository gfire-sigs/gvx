// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package dev.gfire.gvx.viewer;

import java.io.DataInputStream;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.nio.ByteBuffer;

/**
 * The messages between a program in Android and {@code gvx-viewer}, over the standard streams. Each
 * message has one byte for its type, four bytes for the size of its data, and the data.
 */
final class Messages {
    /** The size of the largest data of a message. */
    static final int LIMIT = 1 << 20;

    private static final OutputStream out = new FileOutputStream(FileDescriptor.out);

    private Messages() {}

    /** Gets the messages of the viewer. */
    interface Receiver {
        void receive(int type, byte[] data) throws Exception;
    }

    /** Gives each message of the input to the receiver until the input ends. */
    static void read(Receiver receiver) {
        try (DataInputStream in = new DataInputStream(System.in)) {
            for (;;) {
                int type = in.readUnsignedByte();
                int size = in.readInt();
                if (size < 0 || size > LIMIT) {
                    throw new IOException("a message of " + size + " bytes");
                }
                byte[] data = new byte[size];
                in.readFully(data);
                receiver.receive(type, data);
            }
        } catch (IOException e) {
            System.err.println("the input: " + e); // the viewer ended
        } catch (Exception e) {
            fail("the input", e);
        }
    }

    static void send(int type, byte[] data) {
        send(type, data, data.length);
    }

    /** Writes one message. An error has no effect, because the input then also ends. */
    static synchronized void send(int type, byte[] data, int size) {
        try {
            out.write(ByteBuffer.allocate(5 + size).put((byte) type).putInt(size).put(data, 0, size).array());
        } catch (IOException e) {
            // Nobody reads the output.
        }
    }

    /** Ends the program. Its error output gives the reason to the viewer. */
    static void fail(String name, Exception e) {
        System.err.println(name + ": " + reason(e));
        System.exit(1);
    }

    static Throwable reason(Exception e) {
        return e instanceof InvocationTargetException ? e.getCause() : e;
    }
}
