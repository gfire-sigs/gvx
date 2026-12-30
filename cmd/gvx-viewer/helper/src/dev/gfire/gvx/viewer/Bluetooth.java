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

import android.internal.hidl.base.V1_0.IBase;
import android.os.HwBinder;
import android.os.HwParcel;
import android.os.IHwBinder;
import android.os.IHwInterface;
import android.os.Process;
import android.os.RemoteException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * Runs in Android for {@code gvx-viewer} as the Bluetooth service of the vendor. It has no radio: it
 * gives each packet of Android to the viewer and each packet of the viewer to Android.
 *
 * <p>The user is root, because only root can stop the service of the image. bluetooth.sh starts and ends
 * the program. The program writes lines to the file descriptor 4. The first line is its process ID, and it
 * comes when Android can use the service. A further line comes when the viewer wants the end or ended.
 *
 * <p>The type of a message with a packet is the type of the packet. The types are 1 for a command, 2 for
 * data, 3 for synchronous data, 4 for an event, and 5 for isochronous data.
 */
public final class Bluetooth extends HwBinder {
    /**
     * The type of the message that opens a new radio. The data is a number, and the viewer sends the
     * message back when the radio is ready.
     */
    private static final int OPEN = 'O';
    /** The type of the message that closes the radio. */
    private static final int CLOSE = 'C';
    /** The type of the message that ends the Bluetooth of Android and the program. */
    private static final int END = 'E';

    private static final String HCI_1_0 = "android.hardware.bluetooth@1.0::IBluetoothHci";
    private static final String HCI_1_1 = "android.hardware.bluetooth@1.1::IBluetoothHci";
    /** The type of a packet for each method of the service that sends one. */
    private static final int[] TYPES = {0, 0, 1, 2, 3, 0, 0, 5};
    /** The method of the callback for each type of a packet. */
    private static final int[] CALLBACKS = {0, 0, 3, 4, 2, 5};

    /** Answers the methods that each service has. */
    private final IBase.Stub base = new IBase.Stub() {};
    private final PrintStream script = new PrintStream(new FileOutputStream("/proc/self/fd/4"), true);
    /** The callback of the Bluetooth stack of Android, or null. */
    private IHwBinder stack;
    private int number; // the number of the last radio
    private boolean ready; // the viewer opened the radio of the stack

    private Bluetooth() throws IOException {}

    /** Registers the service. */
    public static void main(String[] args) {
        System.setOut(System.err); // the output has only messages
        try {
            Bluetooth service = new Bluetooth();
            HwBinder.configureRpcThreadpool(1, true);
            service.registerService("default");
            // The script expects the number of the process before the message of the end.
            service.script.println(Process.myPid());
            new Thread(() -> {
                Messages.read(service::receive);
                service.end();
            }, "input").start();
        } catch (Exception e) {
            Messages.fail("the Bluetooth service", e);
        }
        HwBinder.joinRpcThreadpool();
    }

    @Override
    public void onTransact(int method, HwParcel request, HwParcel reply, int flags) throws RemoteException {
        switch (method) {
            case 1: // initialize
                request.enforceInterface(HCI_1_0);
                open(request.readStrongBinder());
                break;
            case 6: // initialize_1_1
                request.enforceInterface(HCI_1_1);
                open(request.readStrongBinder());
                break;
            case 5: // close
                request.enforceInterface(HCI_1_0);
                close(null);
                break;
            case 2: // sendHciCommand
            case 3: // sendAclData
            case 4: // sendScoData
            case 7: // sendIsoData
                request.enforceInterface(method == 7 ? HCI_1_1 : HCI_1_0);
                Messages.send(TYPES[method], bytes(request.readInt8Vector()));
                break;
            case 0x0f43484e: // interfaceChain
                reply.writeStatus(HwParcel.STATUS_SUCCESS);
                reply.writeStringVector(new ArrayList<>(List.of(HCI_1_1, HCI_1_0, "android.hidl.base@1.0::IBase")));
                reply.send();
                return;
            case 0x0f445343: // interfaceDescriptor
                reply.writeStatus(HwParcel.STATUS_SUCCESS);
                reply.writeString(HCI_1_1);
                reply.send();
                return;
            default:
                base.onTransact(method, request, reply, flags);
                return;
        }
        reply.writeStatus(HwParcel.STATUS_SUCCESS);
        reply.send();
    }

    private void open(IHwBinder callback) {
        callback.linkToDeath(cookie -> close(callback), 0);
        int next;
        synchronized (this) {
            stack = callback;
            ready = false;
            next = ++number;
        }
        Messages.send(OPEN, ByteBuffer.allocate(4).putInt(next).array());
    }

    /** Closes the radio. A callback that is not null closes only its own radio. */
    private void close(IHwBinder callback) {
        synchronized (this) {
            if (stack == null || callback != null && callback != stack) {
                return;
            }
            stack = null;
        }
        Messages.send(CLOSE, new byte[0]);
    }

    /** Tells bluetooth.sh to end the Bluetooth of Android and then the program. */
    private void end() {
        script.println();
    }

    /** Applies one message of the viewer. A packet of an earlier radio has no effect. */
    private void receive(int type, byte[] data) throws RemoteException {
        if (type == END) {
            end();
            return;
        }
        IHwBinder callback;
        synchronized (this) {
            if (type == OPEN && ByteBuffer.wrap(data).getInt() == number) {
                ready = true;
            } else if (type == OPEN || !ready) {
                return;
            }
            callback = stack;
        }
        if (callback == null) {
            return;
        }
        HwParcel request = new HwParcel();
        request.writeInterfaceToken("android.hardware.bluetooth@1." + (type == 5 ? 1 : 0) + "::IBluetoothHciCallbacks");
        if (type == OPEN) {
            request.writeInt32(0); // the status of initializationComplete
            call(callback, 1, request);
        } else {
            request.writeInt8Vector(list(data));
            call(callback, CALLBACKS[type], request);
        }
    }

    /** Calls the stack. The end of the stack is not an error, because Android starts it again. */
    private static void call(IHwBinder callback, int method, HwParcel request) {
        HwParcel reply = new HwParcel();
        try {
            callback.transact(method, request, reply, 0);
            reply.verifySuccess();
            request.releaseTemporaryStorage();
        } catch (RemoteException e) {
            // linkToDeath reports the end.
        } finally {
            reply.release();
        }
    }

    private static byte[] bytes(ArrayList<Byte> list) {
        byte[] data = new byte[list.size()];
        for (int i = 0; i < data.length; i++) {
            data[i] = list.get(i);
        }
        return data;
    }

    private static ArrayList<Byte> list(byte[] data) {
        ArrayList<Byte> list = new ArrayList<>(data.length);
        for (byte b : data) {
            list.add(b);
        }
        return list;
    }

    @Override
    public IHwInterface queryLocalInterface(String descriptor) {
        return null;
    }

    @Override
    public boolean linkToDeath(DeathRecipient recipient, long cookie) {
        return true;
    }

    @Override
    public boolean unlinkToDeath(DeathRecipient recipient) {
        return true;
    }
}
