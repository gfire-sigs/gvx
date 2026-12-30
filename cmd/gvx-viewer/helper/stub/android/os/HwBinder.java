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

/** Declares a class of Android that has no public API. */
public abstract class HwBinder implements IHwBinder {
    public abstract void onTransact(int method, HwParcel request, HwParcel reply, int flags) throws RemoteException;

    @Override
    public final native void transact(int method, HwParcel request, HwParcel reply, int flags) throws RemoteException;

    public final native void registerService(String name) throws RemoteException;

    public static final native void configureRpcThreadpool(long threads, boolean callerJoins);

    public static final native void joinRpcThreadpool();
}
