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
package android.internal.hidl.base.V1_0;

import android.os.HwBinder;
import android.os.HwParcel;
import android.os.IHwInterface;
import android.os.RemoteException;

/** Declares a class of Android that has no public API. */
public interface IBase extends IHwInterface {
    abstract class Stub extends HwBinder implements IBase {
        @Override
        public native void onTransact(int method, HwParcel request, HwParcel reply, int flags) throws RemoteException;

        @Override
        public native IHwInterface queryLocalInterface(String descriptor);

        @Override
        public final native boolean linkToDeath(DeathRecipient recipient, long cookie);

        @Override
        public final native boolean unlinkToDeath(DeathRecipient recipient);
    }
}
