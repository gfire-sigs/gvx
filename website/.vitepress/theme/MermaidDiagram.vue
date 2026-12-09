<script setup lang="ts">
import { computed, nextTick, onMounted, ref, useId, useTemplateRef, watch } from 'vue';
import { useData } from 'vitepress';

const props = defineProps<{
  code: string;
}>();

const { isDark } = useData();
const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
const svg = ref('');
const errorMsg = ref('');
const decodedCode = computed(() => decodeURIComponent(props.code));
const svgHost = useTemplateRef<HTMLDivElement>('svgHost');
let renderSeq = 0;

// Wide diagrams shrink to the column width. Stop at 75% of the natural size so
// labels stay legible; the container scrolls horizontally past that point.
const MIN_SCALE = 0.75;

async function applyMinWidth() {
  await nextTick();
  const el = svgHost.value?.querySelector('svg');
  if (!el) {
    return;
  }
  const natural = parseFloat(el.style.maxWidth) || el.viewBox.baseVal.width;
  if (natural > 0) {
    el.style.minWidth = `${Math.round(natural * MIN_SCALE)}px`;
  }
}

// Mermaid derives shades from concrete colors, so resolve the VitePress CSS
// variables to computed values instead of passing var() references.
function readThemeVariables(dark: boolean) {
  const style = getComputedStyle(document.documentElement);
  const v = (name: string, fallback: string) => style.getPropertyValue(name).trim() || fallback;

  const bg = v('--vp-c-bg', dark ? '#1b1b1f' : '#ffffff');
  const bgAlt = v('--vp-c-bg-alt', dark ? '#161618' : '#f6f6f7');
  const bgSoft = v('--vp-c-bg-soft', dark ? '#202127' : '#f6f6f7');
  const text1 = v('--vp-c-text-1', dark ? '#dfdfd6' : '#3c3c43');
  const text2 = v('--vp-c-text-2', dark ? '#98989f' : '#67676c');
  const divider = v('--vp-c-divider', dark ? '#2e2e32' : '#e2e2e3');
  const brand1 = v('--vp-c-brand-1', dark ? '#60a5fa' : '#2563eb');
  const brandSoft = dark ? 'rgba(96, 165, 250, 0.10)' : 'rgba(37, 99, 235, 0.06)';
  const font = v('--vp-font-family-base', 'Inter, ui-sans-serif, system-ui, sans-serif');

  return {
    darkMode: dark,
    fontFamily: font,
    fontSize: '14px',
    background: 'transparent',

    // Flowchart nodes and edges
    primaryColor: bg,
    primaryTextColor: text1,
    primaryBorderColor: brand1,
    secondaryColor: bgAlt,
    tertiaryColor: bgSoft,
    lineColor: text2,
    textColor: text1,
    mainBkg: bg,
    nodeBorder: brand1,
    nodeTextColor: text1,
    clusterBkg: brandSoft,
    clusterBorder: divider,
    titleColor: text1,
    edgeLabelBackground: bgSoft,

    // Sequence diagrams
    actorBkg: bg,
    actorBorder: brand1,
    actorTextColor: text1,
    actorLineColor: divider,
    signalColor: text2,
    signalTextColor: text1,
    labelBoxBkgColor: bg,
    labelBoxBorderColor: brand1,
    labelTextColor: text1,
    loopTextColor: text1,
    noteBkgColor: bgAlt,
    noteBorderColor: divider,
    noteTextColor: text1,
    activationBkgColor: bgAlt,
    activationBorderColor: brand1,
    sequenceNumberColor: bg,
  };
}

async function renderDiagram() {
  const seq = ++renderSeq;
  try {
    await nextTick();
    const { default: mermaid } = await import('mermaid');
    mermaid.initialize({
      startOnLoad: false,
      securityLevel: 'loose',
      theme: 'base',
      themeVariables: readThemeVariables(isDark.value),
      flowchart: {
        htmlLabels: true,
        curve: 'basis',
        padding: 14,
        nodeSpacing: 40,
        rankSpacing: 50,
      },
      sequence: {
        actorMargin: 40,
        boxMargin: 8,
        noteMargin: 10,
        messageMargin: 32,
        mirrorActors: false,
      },
    });
    const renderId = `mermaid-${uid}-${seq}`;
    const result = await mermaid.render(renderId, decodedCode.value);
    if (seq === renderSeq) {
      svg.value = result.svg;
      errorMsg.value = '';
      await applyMinWidth();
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
    <div v-if="svg" ref="svgHost" class="mermaid-svg" v-html="svg" />
    <pre v-else-if="errorMsg" class="mermaid-error">{{ errorMsg }}&#10;&#10;{{ decodedCode }}</pre>
    <pre v-else class="mermaid-fallback">{{ decodedCode }}</pre>
  </div>
</template>
