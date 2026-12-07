import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitepress';
import { syncDocs } from '../scripts/sync-docs.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const websiteDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(websiteDir, '..');

function normalizeBase(raw?: string): string {
  const trimmed = (raw ?? '/').trim();
  if (!trimmed || trimmed === '/') {
    return '/';
  }
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.endsWith('/') ? withLeading : `${withLeading}/`;
}

function watchRepoDocsPlugin() {
  const watchedPaths = [
    path.join(repoRoot, 'docs'),
    path.join(repoRoot, 'README.md'),
    path.join(repoRoot, 'SECURITY.md'),
    path.join(repoRoot, 'CONTRIBUTING.md'),
    path.join(repoRoot, 'CHANGELOG.md'),
    path.join(websiteDir, 'pages'),
  ];

  return {
    name: 'gvx-sync-docs-watcher',
    configureServer(server: {
      watcher: {
        add: (paths: string[]) => void;
        on: (event: string, cb: (file: string) => void) => void;
      };
    }) {
      server.watcher.add(watchedPaths);
      const onChange = (changedFile: string) => {
        if (watchedPaths.some((p) => changedFile === p || changedFile.startsWith(p + path.sep))) {
          syncDocs();
        }
      };
      server.watcher.on('add', onChange);
      server.watcher.on('change', onChange);
      server.watcher.on('unlink', onChange);
    },
  };
}

export default defineConfig({
  base: normalizeBase(process.env.VITEPRESS_BASE),
  srcDir: '.content',
  title: 'gvx',
  description:
    'Run unmodified Linux containers and ELF64 binaries inside one unprivileged process on macOS, Windows, Linux, and Android.',
  cleanUrls: true,
  lastUpdated: false,

  rewrites: {
    'README.md': 'getting-started.md',
    'SECURITY.md': 'security.md',
    'CONTRIBUTING.md': 'contributing.md',
    'CHANGELOG.md': 'changelog.md',
  },

  vite: {
    plugins: [watchRepoDocsPlugin()],
  },

  markdown: {
    config: (md) => {
      const defaultCodeInline = md.renderer.rules.code_inline!;
      md.renderer.rules.code_inline = (tokens, idx, options, env, self) => {
        tokens[idx].attrSet('v-pre', '');
        return defaultCodeInline(tokens, idx, options, env, self);
      };

      const defaultFence = md.renderer.rules.fence!;
      md.renderer.rules.fence = (tokens, idx, options, env, self) => {
        const token = tokens[idx];
        if (token.info.trim().toLowerCase() === 'mermaid') {
          return `<MermaidDiagram code="${encodeURIComponent(token.content)}" />\n`;
        }
        return defaultFence(tokens, idx, options, env, self);
      };
    },
  },

  themeConfig: {
    search: {
      provider: 'local',
    },

    outline: {
      level: [2, 3],
    },

    editLink: {
      text: 'Edit this page on GitHub',
      pattern: ({ filePath }) => {
        const sourceMap: Record<string, string> = {
          'index.md': 'website/pages/index.md',
          'getting-started.md': 'README.md',
          'README.md': 'README.md',
          'security.md': 'SECURITY.md',
          'SECURITY.md': 'SECURITY.md',
          'contributing.md': 'CONTRIBUTING.md',
          'CONTRIBUTING.md': 'CONTRIBUTING.md',
          'changelog.md': 'CHANGELOG.md',
          'CHANGELOG.md': 'CHANGELOG.md',
        };
        const mapped = sourceMap[filePath] ?? filePath;
        return `https://github.com/gfire-sigs/gvx/edit/main/${mapped}`;
      },
    },

    socialLinks: [{ icon: 'github', link: 'https://github.com/gfire-sigs/gvx' }],

    nav: [
      { text: 'Guide', link: '/getting-started' },
      { text: 'Recipes', link: '/docs/recipes/docker-engine' },
      { text: 'Reference', link: '/docs/cli' },
      { text: 'Architecture', link: '/docs/architecture' },
      {
        text: 'Project',
        items: [
          { text: 'Security Policy', link: '/security' },
          { text: 'Contributing', link: '/contributing' },
          { text: 'Changelog', link: '/changelog' },
          { text: 'Go Reference', link: 'https://pkg.go.dev/z.gfire.dev/gvx/pkg/gvx' },
        ],
      },
    ],

    sidebar: [
      {
        text: 'Getting Started',
        items: [
          { text: 'Overview & Install', link: '/getting-started' },
          { text: 'Compatibility', link: '/docs/compatibility' },
          { text: 'Troubleshooting', link: '/docs/troubleshooting' },
          { text: 'Glossary', link: '/docs/glossary' },
        ],
      },
      {
        text: 'Recipes',
        items: [
          { text: 'Docker Engine (docker:dind)', link: '/docs/recipes/docker-engine' },
          { text: 'Kubernetes (k3s)', link: '/docs/recipes/kubernetes' },
          { text: 'Snapshot Images', link: '/docs/recipes/snapshot-image' },
          { text: 'Box64 (amd64 on ARM64)', link: '/docs/recipes/box64-amd64' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'CLI Reference (rungvx)', link: '/docs/cli' },
          { text: 'Host Tunables', link: '/docs/tunables' },
          { text: 'Environment Variables', link: '/docs/environment' },
          { text: 'Control Protocol (gvx-ctrl/2)', link: '/docs/control-protocol' },
        ],
      },
      {
        text: 'Architecture & Internals',
        items: [
          { text: 'System Architecture', link: '/docs/architecture' },
          { text: 'Windows systrap', link: '/docs/systrap-windows' },
          { text: 'Extensions Plan', link: '/docs/extensions-plan' },
          { text: 'Tier 2 File Index', link: '/docs/tier2-index' },
          { text: 'Moonshots (GPU)', link: '/docs/moonshots' },
        ],
      },
      {
        text: 'Component Specs',
        collapsed: true,
        items: [
          { text: 'Sandbox (pkg/gvx)', link: '/docs/components/sandbox' },
          { text: 'CLI (rungvx)', link: '/docs/components/rungvx' },
          { text: 'Hypervisors (hvf & whpx)', link: '/docs/components/hypervisors' },
          { text: 'Host Filesystem (hostfs)', link: '/docs/components/hostfs' },
          { text: 'Volume Filesystem (ext4lite)', link: '/docs/components/ext4lite' },
          { text: 'Networking (netbackend)', link: '/docs/components/netbackend' },
          { text: 'OCI & Host CAs', link: '/docs/components/oci' },
          { text: 'Host Lockdown', link: '/docs/components/hostlockdown' },
          { text: 'Containerd Shim', link: '/docs/components/containerd-shim' },
          { text: 'GPU Extension', link: '/docs/components/gpu-extension' },
          { text: 'Android Runtime', link: '/docs/components/android' },
        ],
      },
      {
        text: 'Project',
        items: [
          { text: 'Security Policy', link: '/security' },
          { text: 'Contributing', link: '/contributing' },
          { text: 'Changelog', link: '/changelog' },
        ],
      },
    ],
  },
});
