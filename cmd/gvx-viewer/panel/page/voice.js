// The worklet of microphone.js. It gives the voice in parts of 20 ms, with 16 bits for each sample.

const size = 960;

registerProcessor('voice', class extends AudioWorkletProcessor {
  part = new Int16Array(size);
  length = 0;

  process([[samples = []]]) {
    for (const sample of samples) {
      this.part[this.length++] = Math.max(-1, Math.min(sample, 1)) * 32767;
      if (this.length < size) continue;
      this.port.postMessage(this.part.buffer, [this.part.buffer]);
      this.part = new Int16Array(size);
      this.length = 0;
    }
    return true;
  }
});
