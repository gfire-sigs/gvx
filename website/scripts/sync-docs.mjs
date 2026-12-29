import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const websiteDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(websiteDir, '..');
const contentDir = path.join(websiteDir, '.content');
const pagesDir = path.join(websiteDir, 'pages');

const GITHUB_BLOB_BASE = 'https://github.com/gfire-sigs/gvx/blob/main';

const NON_STAGED_REPO_LINKS = new Set([
  'LICENSE',
  'UPSTREAM_COMMIT',
  'AGENTS.md',
  'CODE_OF_CONDUCT.md',
  'cmd/gvx-viewer/doc.go',
  'cmd/gvx-viewer/gate/README.md',
  'cmd/gvx-viewer/THIRD_PARTY_LICENSES.txt',
  'ext/workers/gpu-renderer/README.md',
  'pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt',
]);

const ROOT_REWRITES = new Map([
  ['README.md', '/getting-started'],
  ['SECURITY.md', '/security'],
  ['CONTRIBUTING.md', '/contributing'],
  ['CHANGELOG.md', '/changelog'],
]);

const ROOT_FILES = ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md'];

function writeIfChanged(destPath, data) {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  try {
    const existing = fs.readFileSync(destPath);
    if (existing.equals(buf)) {
      return;
    }
  } catch {
    // Destination does not exist yet.
  }
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  fs.writeFileSync(destPath, buf);
}

function transformMarkdown(relRepoPath, raw) {
  let out = raw;

  if (relRepoPath === 'docs/cli.md' || relRepoPath === 'docs/architecture.md') {
    out = out.replace(
      /\n## Contents\r?\n\r?\n<!-- toc:begin -->[\s\S]*?<!-- toc:end -->\r?\n*(?:---\r?\n*)?/,
      '\n',
    );
  }

  // Rewrite relative links in staged markdown so every link resolves inside VitePress
  // or points to GitHub for files outside the website.
  out = out.replace(/\]\(([^)\s]+)\)/g, (match, target) => {
    if (/^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|#|\/)/.test(target)) {
      return match;
    }
    const hashIdx = target.indexOf('#');
    const relTarget = hashIdx === -1 ? target : target.slice(0, hashIdx);
    const fragment = hashIdx === -1 ? '' : target.slice(hashIdx);

    const sourceDir = path.posix.dirname(relRepoPath);
    let resolved = path.posix.normalize(
      sourceDir === '.' ? relTarget : path.posix.join(sourceDir, relTarget),
    );

    if (relRepoPath === 'CHANGELOG.md' && resolved === 'docs/kubernetes.md') {
      resolved = 'docs/recipes/kubernetes.md';
    }

    if (NON_STAGED_REPO_LINKS.has(resolved) || resolved.startsWith('changelogs/')) {
      return `](${GITHUB_BLOB_BASE}/${resolved}${fragment})`;
    }

    if (ROOT_REWRITES.has(resolved)) {
      return `](${ROOT_REWRITES.get(resolved)}${fragment})`;
    }

    if (resolved !== target && relRepoPath === 'CHANGELOG.md') {
      return `](${resolved}${fragment})`;
    }

    return match;
  });

  // Replace autolinked URL in SECURITY.md if needed while keeping valid Markdown.
  return out;
}

function collectFiles(dir, base = dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(full, base, acc);
    } else if (entry.isFile()) {
      acc.push(path.relative(base, full));
    }
  }
  return acc;
}

export function syncDocs() {
  fs.mkdirSync(contentDir, { recursive: true });
  const expectedFiles = new Set();

  // 1. Landing page from website/pages/index.md
  const indexSrc = path.join(pagesDir, 'index.md');
  if (fs.existsSync(indexSrc)) {
    const dest = path.join(contentDir, 'index.md');
    writeIfChanged(dest, fs.readFileSync(indexSrc));
    expectedFiles.add(path.relative(contentDir, dest));
  }

  // 2. Stage docs/**/*.md and any remaining static assets
  const docsSrcDir = path.join(repoRoot, 'docs');
  for (const rel of collectFiles(docsSrcDir)) {
    const posixRel = rel.split(path.sep).join('/');
    if (!posixRel.endsWith('.md') && !posixRel.endsWith('.svg')) {
      continue;
    }
    const src = path.join(docsSrcDir, rel);
    const dest = path.join(contentDir, 'docs', rel);
    if (posixRel.endsWith('.md')) {
      const transformed = transformMarkdown(`docs/${posixRel}`, fs.readFileSync(src, 'utf8'));
      writeIfChanged(dest, transformed);
    } else {
      writeIfChanged(dest, fs.readFileSync(src));
    }
    expectedFiles.add(path.relative(contentDir, dest));
  }

  // 4. Stage selected root Markdown files
  for (const file of ROOT_FILES) {
    const src = path.join(repoRoot, file);
    if (!fs.existsSync(src)) {
      continue;
    }
    const dest = path.join(contentDir, file);
    const transformed = transformMarkdown(file, fs.readFileSync(src, 'utf8'));
    writeIfChanged(dest, transformed);
    expectedFiles.add(path.relative(contentDir, dest));
  }

  // 5. Stage website/public/* into .content/public/*
  const publicSrcDir = path.join(websiteDir, 'public');
  if (fs.existsSync(publicSrcDir)) {
    for (const rel of collectFiles(publicSrcDir)) {
      const src = path.join(publicSrcDir, rel);
      const dest = path.join(contentDir, 'public', rel);
      writeIfChanged(dest, fs.readFileSync(src));
      expectedFiles.add(path.relative(contentDir, dest));
    }
  }

  // 6. Prune stale staged files
  for (const existingRel of collectFiles(contentDir)) {
    if (!expectedFiles.has(existingRel)) {
      fs.rmSync(path.join(contentDir, existingRel), { force: true });
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  syncDocs();
}
