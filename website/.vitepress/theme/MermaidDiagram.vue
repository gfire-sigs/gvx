<script setup lang="ts">
import { computed, onMounted, ref, useId, watch } from 'vue';
import { useData } from 'vitepress';

const props = defineProps<{
  code: string;
}>();

const { isDark } = useData();
const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
const svg = ref('');
const errorMsg = ref('');
const decodedCode = computed(() => decodeURIComponent(props.code));
let renderSeq = 0;

async function renderDiagram() {
  const seq = ++renderSeq;
  try {
    const { default: mermaid } = await import('mermaid');
    mermaid.initialize({
      startOnLoad: false,
      securityLevel: 'loose',
      theme: isDark.value ? 'dark' : 'default',
      flowchart: {
        htmlLabels: true,
        curve: 'basis',
      },
    });
    const renderId = `mermaid-${uid}-${seq}`;
    const result = await mermaid.render(renderId, decodedCode.value);
    if (seq === renderSeq) {
      svg.value = result.svg;
      errorMsg.value = '';
    }
  } catch (err) {
    if (seq === renderSeq) {
      errorMsg.value = err instanceof Error ? err.message : String(err);
    }
  }
}

onMounted(() => {
  void renderDiagram();
});

watch(isDark, () => {
  void renderDiagram();
});
</script>

<template>
  <div class="mermaid-diagram">
    <div v-if="svg" class="mermaid-svg" v-html="svg" />
    <pre v-else-if="errorMsg" class="mermaid-error">{{ errorMsg }}&#10;&#10;{{ decodedCode }}</pre>
    <pre v-else class="mermaid-fallback">{{ decodedCode }}</pre>
  </div>
</template>
