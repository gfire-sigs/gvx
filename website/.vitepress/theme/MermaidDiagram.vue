<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId, useTemplateRef, watch } from 'vue';
import { useData } from 'vitepress';
import { renderMermaidSvg } from './mermaidRuntime';

const props = defineProps<{
  code: string;
}>();

const { isDark } = useData();
const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
const svg = ref('');
const errorMsg = ref('');
const decodedCode = computed(() => decodeURIComponent(props.code));

const wrapperRef = useTemplateRef<HTMLDivElement>('wrapperRef');
const scrollHost = useTemplateRef<HTMLDivElement>('scrollHost');
const svgHost = useTemplateRef<HTMLDivElement>('svgHost');
const lightboxHost = useTemplateRef<HTMLDivElement>('lightboxHost');

const canScrollLeft = ref(false);
const canScrollRight = ref(false);
const isVisible = ref(false);
const isLightboxOpen = ref(false);
const zoom = ref(1);
const naturalWidth = ref(0);

let renderSeq = 0;
let intersectionObserver: IntersectionObserver | null = null;
let resizeObserver: ResizeObserver | null = null;

// Wide diagrams shrink to the column width on desktop/tablet, stopping at 75%
// of natural width so labels stay legible. On mobile (<= 640px), diagrams fit
// the viewport cleanly and can be inspected at 100%+ in the lightbox.
const MIN_SCALE = 0.75;
const MOBILE_BREAKPOINT = 640;

function updateScrollState() {
  const el = scrollHost.value;
  if (!el) {
    canScrollLeft.value = false;
    canScrollRight.value = false;
    return;
  }
  const maxScroll = el.scrollWidth - el.clientWidth;
  canScrollLeft.value = el.scrollLeft > 4;
  canScrollRight.value = maxScroll > 4 && el.scrollLeft < maxScroll - 4;
}

function applySvgSizing() {
  const el = svgHost.value?.querySelector('svg');
  if (!el) {
    return;
  }
  const parsed = parseFloat(el.style.maxWidth) || el.viewBox.baseVal.width;
  if (parsed > 0) {
    naturalWidth.value = parsed;
    if (window.innerWidth <= MOBILE_BREAKPOINT) {
      el.style.minWidth = '0px';
    } else {
      el.style.minWidth = `${Math.round(parsed * MIN_SCALE)}px`;
    }
  }
  updateScrollState();
}

function applyLightboxSizing() {
  const el = lightboxHost.value?.querySelector('svg');
  if (!el) {
    return;
  }
  const baseWidth = naturalWidth.value || el.viewBox.baseVal.width || 800;
  el.style.maxWidth = 'none';
  el.style.minWidth = '0px';
  el.style.width = `${Math.round(baseWidth * zoom.value)}px`;
  el.style.height = 'auto';
}

async function renderDiagram() {
  if (!isVisible.value) {
    return;
  }
  const seq = ++renderSeq;
  try {
    await nextTick();
    const renderId = `mermaid-${uid}-${seq}`;
    const rendered = await renderMermaidSvg(renderId, decodedCode.value, isDark.value);
    if (seq === renderSeq) {
      svg.value = rendered;
      errorMsg.value = '';
      await nextTick();
      applySvgSizing();
      if (isLightboxOpen.value) {
        applyLightboxSizing();
      }
    }
  } catch (err) {
    if (seq === renderSeq) {
      errorMsg.value = err instanceof Error ? err.message : String(err);
    }
  }
}

function openLightbox() {
  if (!svg.value) {
    return;
  }
  zoom.value = 1;
  isLightboxOpen.value = true;
  nextTick(() => {
    applyLightboxSizing();
  });
}

function closeLightbox() {
  isLightboxOpen.value = false;
}

function adjustZoom(delta: number) {
  zoom.value = Math.min(2.5, Math.max(0.5, Number((zoom.value + delta).toFixed(2))));
  nextTick(() => {
    applyLightboxSizing();
  });
}

function resetZoom() {
  zoom.value = 1;
  nextTick(() => {
    applyLightboxSizing();
  });
}

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape' && isLightboxOpen.value) {
    closeLightbox();
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKeydown);

  if (typeof ResizeObserver !== 'undefined' && scrollHost.value) {
    resizeObserver = new ResizeObserver(() => {
      applySvgSizing();
    });
    resizeObserver.observe(scrollHost.value);
  }

  if (typeof IntersectionObserver !== 'undefined' && wrapperRef.value) {
    intersectionObserver = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          isVisible.value = true;
          intersectionObserver?.disconnect();
          intersectionObserver = null;
          void renderDiagram();
        }
      },
      { rootMargin: '400px 0px' },
    );
    intersectionObserver.observe(wrapperRef.value);
  } else {
    isVisible.value = true;
    void renderDiagram();
  }
});

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown);
  intersectionObserver?.disconnect();
  resizeObserver?.disconnect();
});

watch(isDark, () => {
  if (isVisible.value) {
    void renderDiagram();
  }
});
</script>

<template>
  <div
    ref="wrapperRef"
    class="mermaid-diagram-wrap"
    :class="{
      'can-scroll-left': canScrollLeft,
      'can-scroll-right': canScrollRight,
    }"
  >
    <button
      v-if="svg"
      type="button"
      class="mermaid-expand-btn"
      aria-label="Expand diagram"
      title="Expand diagram"
      @click="openLightbox"
    >
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
        <path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7" />
      </svg>
    </button>

    <div ref="scrollHost" class="mermaid-diagram" @scroll.passive="updateScrollState">
      <div v-if="svg" ref="svgHost" class="mermaid-svg" v-html="svg" />
      <pre v-else-if="errorMsg" class="mermaid-error">{{ errorMsg }}&#10;&#10;{{ decodedCode }}</pre>
      <pre v-else class="mermaid-fallback">{{ decodedCode }}</pre>
    </div>

    <Teleport to="body">
      <div
        v-if="isLightboxOpen"
        class="mermaid-lightbox-backdrop"
        role="dialog"
        aria-modal="true"
        aria-label="Expanded diagram view"
        @click.self="closeLightbox"
      >
        <div class="mermaid-lightbox-panel">
          <div class="mermaid-lightbox-toolbar">
            <span class="mermaid-lightbox-zoom-label">{{ Math.round(zoom * 100) }}%</span>
            <button type="button" class="mermaid-lb-btn" aria-label="Zoom out" @click="adjustZoom(-0.25)">-</button>
            <button type="button" class="mermaid-lb-btn" @click="resetZoom">Reset</button>
            <button type="button" class="mermaid-lb-btn" aria-label="Zoom in" @click="adjustZoom(0.25)">+</button>
            <button type="button" class="mermaid-lb-btn mermaid-lb-close" aria-label="Close" @click="closeLightbox">Close</button>
          </div>
          <div ref="lightboxHost" class="mermaid-lightbox-canvas" v-html="svg" />
        </div>
      </div>
    </Teleport>
  </div>
</template>
