// The microphone of the user. The browser asks the user for it.

const rate = 48000;
const most = 10; // the parts of 20 ms in one request; the server refuses more
const limit = 2000; // the longest wait for a part, in milliseconds, as in ../microphone.go

// listen opens the microphone. It returns a function that gives the voice to send, and that then
// closes the microphone. It ends when send fails or returns false, when the browser gives no voice any
// more, and when the user removes the device or the permission. The voice that comes while send runs
// waits, but only the last 200 ms of it.
export async function listen() {
  const context = new AudioContext({ sampleRate: rate });
  let stream, parts = [], wake = () => {};
  const close = () => {
    stream?.getTracks().forEach(track => track.stop());
    context.close();
  };
  try {
    await context.audioWorklet.addModule('voice.js');
    stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const voice = new AudioWorkletNode(context, 'voice', { numberOfOutputs: 0, channelCount: 1, channelCountMode: 'explicit' });
    voice.port.onmessage = ({ data }) => {
      parts = [...parts, data].slice(-most);
      wake();
    };
    context.createMediaStreamSource(stream).connect(voice);
  } catch (error) {
    close();
    throw error;
  }
  return async send => {
    for (;;) {
      if (!parts.length) await new Promise(done => { wake = done; setTimeout(done, limit); });
      const body = new Blob(parts);
      parts = [];
      if (!stream.active || !body.size || !await send(body).catch(() => false)) break;
    }
    close();
  };
}
