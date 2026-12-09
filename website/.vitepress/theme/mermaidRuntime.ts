type MermaidModule = typeof import('mermaid').default;

let mermaidPromise: Promise<MermaidModule> | null = null;
let initializedDark: boolean | null = null;
let renderQueue: Promise<unknown> = Promise.resolve();

function loadMermaid(): Promise<MermaidModule> {
  if (!mermaidPromise) {
    mermaidPromise = import('mermaid').then((mod) => mod.default);
  }
  return mermaidPromise;
}

// Mermaid derives shades from concrete colors, so resolve the VitePress CSS
// variables to computed values instead of passing var() references.
function readThemeConfig(dark: boolean) {
  const style = getComputedStyle(document.documentElement);
  const v = (name: string, fallback: string) => style.getPropertyValue(name).trim() || fallback;

  const bg = v('--vp-c-bg', dark ? '#1b1b1f' : '#ffffff');
  const bgAlt = v('--vp-c-bg-alt', dark ? '#161618' : '#f6f6f7');
  const bgSoft = v('--vp-c-bg-soft', dark ? '#202127' : '#f6f6f7');
  const text1 = v('--vp-c-text-1', dark ? '#dfdfd6' : '#3c3c43');
  const text2 = v('--vp-c-text-2', dark ? '#98989f' : '#67676c');
  const border = v('--vp-c-border', dark ? '#3c3f44' : '#c2c2c4');
  const brand1 = v('--vp-c-brand-1', dark ? '#60a5fa' : '#2563eb');
  const brandSoft = dark ? 'rgba(96, 165, 250, 0.10)' : 'rgba(37, 99, 235, 0.06)';
  const font = v('--vp-font-family-base', 'Inter, ui-sans-serif, system-ui, sans-serif');

  const themeVariables = {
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
    clusterBorder: border,
    titleColor: text1,
    edgeLabelBackground: bg,

    // Sequence diagrams
    actorBkg: bg,
    actorBorder: brand1,
    actorTextColor: text1,
    actorLineColor: border,
    signalColor: text2,
    signalTextColor: text1,
    labelBoxBkgColor: bg,
    labelBoxBorderColor: brand1,
    labelTextColor: text1,
    loopTextColor: text1,
    noteBkgColor: bgAlt,
    noteBorderColor: border,
    noteTextColor: text1,
    activationBkgColor: bgAlt,
    activationBorderColor: brand1,
    sequenceNumberColor: bg,
  };

  // Inject label typography into themeCSS so Mermaid's offscreen measurement
  // on document.body matches the final painted dimensions inside .vp-doc.
  const themeCSS = `
    .nodeLabel, .nodeLabel p, .nodeLabel span, .nodeLabel div,
    .cluster-label, .cluster-label p, .cluster-label span {
      margin: 0;
      line-height: 1.4;
    }
    .edgeLabel, .edgeLabel p, .edgeLabel span {
      margin: 0;
      font-size: 12px;
      line-height: 1.35;
      color: ${text2};
    }
    .labelBkg {
      opacity: 1 !important;
      background-color: ${bg} !important;
      padding: 2px 6px;
      border-radius: 4px;
    }
    .edgeLabel rect {
      opacity: 1 !important;
      fill: ${bg} !important;
    }
    .node rect {
      rx: 8px;
      ry: 8px;
      stroke-width: 1.5px;
    }
    .cluster rect {
      rx: 12px;
      ry: 12px;
      stroke-dasharray: 4 4;
    }
    .actor {
      rx: 8px;
      ry: 8px;
    }
  `;

  return { themeVariables, themeCSS };
}

export function renderMermaidSvg(id: string, code: string, dark: boolean): Promise<string> {
  const task = renderQueue.then(async () => {
    const mermaid = await loadMermaid();
    if (document.fonts?.ready) {
      await document.fonts.ready;
    }

    if (initializedDark !== dark) {
      const { themeVariables, themeCSS } = readThemeConfig(dark);
      mermaid.initialize({
        startOnLoad: false,
        securityLevel: 'strict',
        htmlLabels: true,
        theme: 'base',
        themeVariables,
        themeCSS,
        flowchart: {
          htmlLabels: true,
          curve: 'basis',
          padding: 16,
          nodeSpacing: 40,
          rankSpacing: 50,
          wrappingWidth: 280,
        },
        sequence: {
          actorMargin: 40,
          boxMargin: 8,
          noteMargin: 10,
          messageMargin: 32,
          mirrorActors: false,
        },
      });
      initializedDark = dark;
    }

    const result = await mermaid.render(id, code);
    return result.svg;
  });

  // Keep the queue alive even if one diagram fails to parse.
  renderQueue = task.catch(() => undefined);
  return task;
}
