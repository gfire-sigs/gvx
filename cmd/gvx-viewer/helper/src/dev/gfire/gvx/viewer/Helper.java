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

import android.content.AttributionSource;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.ContextWrapper;
import android.media.AudioAttributes;
import android.media.AudioDeviceInfo;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaRecorder;
import android.os.DeadObjectException;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Process;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * Runs in Android for {@code gvx-viewer}. Over the standard streams, it sends the sound of Android,
 * exchanges the text of the clipboard, and gives a voice to the apps that record the microphone.
 *
 * <p>The arguments name the functions: {@code sound}, {@code clipboard}, and {@code microphone}. The
 * user is {@code shell}, whose package has the permissions for them. The program ends at the end of
 * its input. Each message has one byte for its type, four bytes for the size of its data, and the
 * data.
 */
public final class Helper {
    /** The type of a message with the text of the clipboard in UTF-8, in both directions. */
    private static final int TEXT = 'T';
    /** The type of a message with sound: 16 bits, little-endian, two channels, 48,000 Hz. */
    private static final int SOUND = 'S';
    /** The type of a message with the voice: 16 bits, little-endian, one channel, 48,000 Hz. */
    private static final int VOICE = 'V';
    /** The type of a message that tells why a function does not work. */
    private static final int PROBLEM = 'P';

    /** The size of the largest data of a message. */
    private static final int LIMIT = 1 << 20;
    private static final int RATE = 48000;
    /** The bytes of 20 ms of sound. */
    private static final int BLOCK = RATE / 50 * 4;
    /** The number of silent blocks before the sound pauses. */
    private static final int QUIET = 25;

    private static final OutputStream out = new FileOutputStream(FileDescriptor.out);
    /** A service of Android. Without a reference to it, its end is not reported. */
    private static IBinder service;

    private Helper() {}

    /** Starts the functions in args. */
    public static void main(String[] args) {
        System.setOut(System.err); // the output has only messages
        Looper.prepareMainLooper();
        try {
            start(args);
        } catch (Exception e) {
            fail("the start", e);
        }
        Looper.loop();
    }

    private static void start(String[] args) throws Exception {
        // This program outlives the services of Android, but its listeners do not. The viewer starts
        // a new program after its end.
        service = (IBinder) Class.forName("android.os.ServiceManager")
                .getMethod("getServiceOrThrow", String.class)
                .invoke(null, Context.CLIPBOARD_SERVICE);
        service.linkToDeath(() -> fail("the services of Android", new DeadObjectException()), 0);
        Class<?> activityThread = Class.forName("android.app.ActivityThread");
        Object thread = activityThread.getMethod("systemMain").invoke(null);
        Context context = new Shell((Context) activityThread.getMethod("getSystemContext").invoke(thread));
        Clipboard clipboard = null;
        Microphone microphone = null;
        for (String name : args) {
            switch (name) {
                case "sound":
                    run("sound", () -> record(context));
                    break;
                case "clipboard":
                    clipboard = new Clipboard(context);
                    break;
                case "microphone":
                    microphone = new Microphone(context);
                    break;
                default:
                    throw new IllegalArgumentException(name);
            }
        }
        Clipboard text = clipboard;
        Microphone voice = microphone;
        new Thread(() -> read(text, voice), "input").start();
    }

    /** A function that runs on its own thread. */
    private interface Function {
        void run() throws Exception;
    }

    private static void run(String name, Function f) {
        new Thread(() -> {
            try {
                f.run();
            } catch (Exception e) {
                report(name, e);
            }
        }, name).start();
    }

    /** Ends the program. Its error output gives the reason to the viewer. */
    private static void fail(String name, Exception e) {
        System.err.println(name + ": " + reason(e));
        System.exit(1);
    }

    private static void report(String name, Exception e) {
        send(PROBLEM, (name + ": " + reason(e)).getBytes(StandardCharsets.UTF_8));
    }

    private static Throwable reason(Exception e) {
        return e instanceof InvocationTargetException ? e.getCause() : e;
    }

    /** Applies each message of the input. The program ends with the input. */
    private static void read(Clipboard clipboard, Microphone microphone) {
        try (DataInputStream in = new DataInputStream(System.in)) {
            for (;;) {
                int type = in.readUnsignedByte();
                int size = in.readInt();
                if (size < 0 || size > LIMIT) {
                    throw new IOException("a message of " + size + " bytes");
                }
                byte[] data = new byte[size];
                in.readFully(data);
                if (type == TEXT && clipboard != null) {
                    clipboard.set(new String(data, StandardCharsets.UTF_8));
                } else if (type == VOICE && microphone != null) {
                    microphone.play(data);
                }
            }
        } catch (EOFException e) {
            System.exit(0);
        } catch (Exception e) {
            fail("the input", e);
        }
    }

    private static void send(int type, byte[] data) {
        send(type, data, data.length);
    }

    /** Writes one message. After an error nobody reads the output, so the program ends. */
    private static synchronized void send(int type, byte[] data, int size) {
        try {
            out.write(ByteBuffer.allocate(5 + size).put((byte) type).putInt(size).put(data, 0, size).array());
        } catch (IOException e) {
            System.exit(1);
        }
    }

    /**
     * Sends the sound that Android mixes. While this runs, Android plays all sound into the remote
     * submix, which is its device for a recording of the output. Silence is not sent.
     */
    private static void record(Context context) throws InterruptedException {
        byte[] block = new byte[BLOCK];
        for (;;) {
            AudioRecord record = new AudioRecord.Builder()
                    .setContext(context)
                    .setAudioSource(MediaRecorder.AudioSource.REMOTE_SUBMIX)
                    .setAudioFormat(format(AudioFormat.CHANNEL_IN_STEREO))
                    .setBufferSizeInBytes(8 * BLOCK)
                    .build();
            try {
                record.startRecording();
                int size;
                for (int quiet = QUIET; (size = record.read(block, 0, BLOCK)) >= 0;) {
                    quiet = isSilent(block, size) ? quiet + 1 : 0;
                    if (quiet < QUIET) {
                        send(SOUND, block, size);
                    }
                }
            } finally {
                record.release();
            }
            Thread.sleep(1000); // the sound server of Android started again
        }
    }

    private static AudioFormat format(int channels) {
        return new AudioFormat.Builder()
                .setSampleRate(RATE)
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setChannelMask(channels)
                .build();
    }

    private static boolean isSilent(byte[] block, int size) {
        for (int i = 0; i < size; i++) {
            if (block[i] != 0) {
                return false;
            }
        }
        return true;
    }

    /** The clipboard of Android. */
    private static final class Clipboard {
        private final ClipboardManager manager;
        private String last; // the last text of either side, so no text goes back

        Clipboard(Context context) throws ReflectiveOperationException {
            // The manager of the system context has the package name "android", which is not ours.
            var constructor = ClipboardManager.class.getDeclaredConstructor(Context.class, Handler.class);
            constructor.setAccessible(true);
            manager = constructor.newInstance(context, new Handler(Looper.getMainLooper()));
            manager.addPrimaryClipChangedListener(this::changed);
        }

        synchronized void set(String text) {
            last = text;
            try {
                manager.setPrimaryClip(ClipData.newPlainText(null, text));
            } catch (RuntimeException e) { // for example, the system server is busy
                report("clipboard", e);
            }
        }

        private synchronized void changed() {
            ClipData clip;
            try {
                clip = manager.getPrimaryClip();
            } catch (RuntimeException e) { // Android can accept a text that is too long for its answer
                report("clipboard", e);
                return;
            }
            CharSequence value = clip == null ? null : clip.getItemAt(0).getText();
            if (value == null || value.toString().equals(last)) {
                return;
            }
            last = value.toString();
            byte[] data = last.getBytes(StandardCharsets.UTF_8);
            if (data.length <= LIMIT) { // the limit of Android is lower
                send(TEXT, data);
            }
        }
    }

    /**
     * The microphone of Android. An audio policy connects each app that records with a track of
     * this program. The policy has no public API.
     */
    private static final class Microphone {
        private static final String PACKAGE = "android.media.audiopolicy.";
        /** The sources of a recorder that wants a microphone. */
        private static final int[] SOURCES = {
            MediaRecorder.AudioSource.DEFAULT,
            MediaRecorder.AudioSource.MIC,
            MediaRecorder.AudioSource.CAMCORDER,
            MediaRecorder.AudioSource.VOICE_RECOGNITION,
            MediaRecorder.AudioSource.VOICE_COMMUNICATION,
            MediaRecorder.AudioSource.UNPROCESSED,
            MediaRecorder.AudioSource.VOICE_PERFORMANCE,
        };
        /** The silence before the voice after a gap, 100 ms. It fills the gaps of a late sender. */
        private static final byte[] LEAD = new byte[RATE * 2 / 10];

        private final Context context;
        private final AudioManager manager;
        private Object policy;
        private AudioTrack track;
        private int written; // the frames in the track since its start
        private boolean skips;

        Microphone(Context context) throws ReflectiveOperationException {
            this.context = context;
            manager = context.getSystemService(AudioManager.class);
            start();
        }

        /** Registers the policy, and starts a track with a lead. */
        private void start() throws ReflectiveOperationException {
            Class<?> ruleType = Class.forName(PACKAGE + "AudioMixingRule");
            Class<?> mixType = Class.forName(PACKAGE + "AudioMix");
            Object rule = create(ruleType.getName() + "$Builder");
            call(rule, "setTargetMixRole", int.class, constant(ruleType, "MIX_ROLE_INJECTOR"));
            for (int source : SOURCES) {
                AudioAttributes.Builder attributes = new AudioAttributes.Builder();
                call(attributes, "setCapturePreset", int.class, source);
                rule.getClass().getMethod("addMixRule", int.class, Object.class)
                        .invoke(rule, constant(ruleType, "RULE_MATCH_ATTRIBUTE_CAPTURE_PRESET"), attributes.build());
            }
            Object mix = Class.forName(PACKAGE + "AudioMix$Builder").getConstructor(ruleType).newInstance(build(rule));
            call(mix, "setFormat", AudioFormat.class, format(AudioFormat.CHANNEL_OUT_MONO));
            call(mix, "setRouteFlags", int.class, constant(mixType, "ROUTE_FLAG_LOOP_BACK"));
            mix = build(mix);
            policy = Class.forName(PACKAGE + "AudioPolicy$Builder").getConstructor(Context.class).newInstance(context);
            call(policy, "addMix", mixType, mix);
            policy = build(policy);
            Object status = call(manager, "registerAudioPolicy", policy.getClass(), policy);
            if (!status.equals(0)) {
                throw new IllegalStateException("Android refuses the audio policy: " + status);
            }
            // The track must play only into the mix, and the address of a mix is its registration.
            Object address = mixType.getMethod("getRegistration").invoke(mix);
            AudioDeviceInfo device = null;
            for (AudioDeviceInfo d : manager.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) {
                if (d.getAddress().equals(address)) {
                    device = d;
                }
            }
            track = new AudioTrack.Builder()
                    .setContext(context)
                    .setAudioFormat(format(AudioFormat.CHANNEL_OUT_MONO))
                    .setBufferSizeInBytes(4 * LEAD.length)
                    .build();
            if (device == null || !track.setPreferredDevice(device)) {
                throw new IllegalStateException("Android has no device for the microphone");
            }
            track.setStartThresholdInFrames(LEAD.length / 2); // else a track starts with a full buffer
            track.play();
            written = 0;
            write(LEAD);
        }

        /**
         * Plays a part of the voice. It never waits. When the voice of two leads waits, it skips parts
         * until one lead is left, because one gap is better than a delay that stays.
         */
        void play(byte[] voice) throws ReflectiveOperationException {
            // The voice had a gap, or Android changed its devices. After such a change it ends each
            // track of the policy, so a new policy is necessary.
            if (waits() <= 0) {
                track.release();
                call(manager, "unregisterAudioPolicy", policy.getClass(), policy);
                start();
            }
            skips = waits() > (skips ? LEAD.length : 2 * LEAD.length);
            if (!skips) {
                write(voice);
            }
        }

        /** The bytes in the track that Android did not take. */
        private int waits() {
            return (written - track.getPlaybackHeadPosition()) * 2;
        }

        private void write(byte[] data) {
            written += Math.max(track.write(data, 0, data.length, AudioTrack.WRITE_NON_BLOCKING), 0) / 2;
        }

        private static Object create(String name) throws ReflectiveOperationException {
            return Class.forName(name).getConstructor().newInstance();
        }

        private static Object build(Object builder) throws ReflectiveOperationException {
            return builder.getClass().getMethod("build").invoke(builder);
        }

        private static Object call(Object o, String name, Class<?> type, Object value)
                throws ReflectiveOperationException {
            return o.getClass().getMethod(name, type).invoke(o, value);
        }

        private static int constant(Class<?> type, String name) throws ReflectiveOperationException {
            return type.getField(name).getInt(null);
        }
    }

    /** The context of the package of the user {@code shell}. */
    private static final class Shell extends ContextWrapper {
        private static final String PACKAGE = "com.android.shell";

        Shell(Context base) {
            super(base);
        }

        @Override
        public String getPackageName() {
            return PACKAGE;
        }

        @Override
        public String getOpPackageName() {
            return PACKAGE;
        }

        @Override
        public AttributionSource getAttributionSource() {
            return new AttributionSource.Builder(Process.myUid()).setPackageName(PACKAGE).build();
        }

        @Override
        public Context getApplicationContext() {
            return this;
        }
    }
}
