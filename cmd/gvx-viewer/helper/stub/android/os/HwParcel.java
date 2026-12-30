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
package android.os;

import java.util.ArrayList;

/** Declares a class of Android that has no public API. */
public class HwParcel {
    public static final int STATUS_SUCCESS = 0;

    public final native void enforceInterface(String name);

    public final native IHwBinder readStrongBinder();

    public final native ArrayList<Byte> readInt8Vector();

    public final native void writeInterfaceToken(String name);

    public final native void writeStatus(int status);

    public final native void writeInt32(int value);

    public final native void writeString(String value);

    public final native void writeInt8Vector(ArrayList<Byte> values);

    public final native void writeStringVector(ArrayList<String> values);

    public final native void send();

    public final native void verifySuccess();

    public final native void releaseTemporaryStorage();

    public final native void release();
}
