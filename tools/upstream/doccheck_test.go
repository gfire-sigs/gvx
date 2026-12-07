package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHeadingSlugsMatchGitHubAnchors(t *testing.T) {
	text := strings.Join([]string{
		"## 3.3 Stub-Process Execution Engine: `platform/systrap`",
		"## Setup",
		"## Setup",
		"```sh",
		"## Fenced heading is not a heading",
		"```",
		"### Under_scores and  double  spaces ###",
		"## [Link](x.md) and <b>HTML</b>",
		"    ## Indented code is not a heading",
		"##NoSpaceAfterHashes",
	}, "\n")
	want := []string{
		"33-stub-process-execution-engine-platformsystrap",
		"setup",
		"setup-1",
		"under_scores-and--double--spaces",
		"link-and-html",
	}
	if got := headingSlugs(text); !slices.Equal(got, want) {
		t.Fatalf("headingSlugs =\n%q\nwant\n%q", got, want)
	}
}

func TestCheckDocReferencesReportsUnresolvedLinksAnchorsAndPaths(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/guide.md", strings.Join([]string{
		"# Guide",
		"",
		"## 2. Setup",
		"",
		"## Setup",
		"",
		"## Setup",
		"",
		"[peer](peer.md#22-isolation-model) [self](#2-setup) [repeat](#setup-1) [first](#setup) [dir](sub) [up](../CONTRIBUTING.md#4-commit-documentation-and-review-standards)",
		"[web](https://example.com) [mail](mailto:a@example.com) [gone](gone.md) [anchor](peer.md#missing) [path](sub/gone.md)",
		"`pkg/real/x.go` `pkg/real/x.go:12` `pkg/real/x.go:12-20` `pkg/real` `pkg/fd.HostHandle` `android/arm64` `pkg/*/x.go` `pkg/{a,b}/x.go` `pkg/real/...` `not/a/path` `go test ./pkg/real/...`",
		"`pkg/gone/x.go` `docs/gone.md` `pkg/real/x.gone`",
		"",
		"```sh",
		"[fenced](gone.md) `pkg/gone/x.go`",
		"```",
		"`[masked](gone.md)`",
	}, "\n"))
	writeTestFile(t, root, "docs/peer.md", "# Peer\n\n## 2.2 Isolation Model\n")
	writeTestFile(t, root, "docs/sub/here.md", "# Here\n")
	writeTestFile(t, root, "pkg/real/x.go", "package real\n")
	writeTestFile(t, root, "pkg/fd/fd.go", "package fd\n")
	writeTestFile(t, root, "CONTRIBUTING.md", "# Contributing\n\n## 4. Commit, Documentation, and Review Standards\n")
	writeTestFile(t, root, "CHANGELOG.md", "[historical](gone.md) `pkg/gone/x.go`\n")
	writeTestFile(t, root, ".github/pull_request_template.md", "[contributing](../CONTRIBUTING.md) `[template](missing.md)`\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/guide.md", Line: 10, Message: "link target gone.md does not exist"},
		{File: "docs/guide.md", Line: 10, Message: "anchor #missing does not exist in docs/peer.md"},
		{File: "docs/guide.md", Line: 10, Message: "link target sub/gone.md does not exist"},
		{File: "docs/guide.md", Line: 12, Message: "repository path pkg/gone/x.go does not exist"},
		{File: "docs/guide.md", Line: 12, Message: "repository path docs/gone.md does not exist"},
		{File: "docs/guide.md", Line: 12, Message: "repository path pkg/real/x.gone does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestRunDocCheckModePrintsViolationsAndFails(t *testing.T) {
	root, _ := writeMainRepo(t, cleanRepo())
	writeTestFile(t, root, "docs/environment.md", "| Variable | Effect | Default | Source |\n| :--- | :--- | :--- | :--- |\n| `GVX_ONE` | Does something. | Off | `pkg/real/x.go` |\n")
	writeTestFile(t, root, "pkg/real/x.go", "package real\n\nvar one = os.Getenv(\"GVX_ONE\")\n")
	writeTestFile(t, root, "README.md", "[environment](docs/environment.md)\n[gone](docs/gone.md)\n")

	_, stderr, err := runTool(t, "-mode=doccheck", "-root", root)
	if err == nil || !strings.Contains(err.Error(), "documentation references failed with 1 finding(s)") {
		t.Fatalf("doccheck err = %v, want one finding", err)
	}
	if !strings.Contains(stderr, "README.md:2: link target docs/gone.md does not exist") {
		t.Fatalf("stderr lacks the violation:\n%s", stderr)
	}

	writeTestFile(t, root, "docs/ok.md", "# OK\n\n## Details\n")
	writeTestFile(t, root, "README.md", "[environment](docs/environment.md)\n[ok](docs/ok.md#details) `docs/ok.md`\n")
	if _, stderr, err := runTool(t, "-mode=doccheck", "-root", root); err != nil || stderr != "" {
		t.Fatalf("doccheck of a consistent tree: err=%v stderr=%q", err, stderr)
	}
}

func TestCheckHubInventoriesRequiresEachIndexToListItsMembers(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/guide.md", "# Guide\n")
	writeTestFile(t, root, "docs/lone.md", "# Lone\n")
	writeTestFile(t, root, ".github/pull_request_template.md", "# Template\n")
	inventories := []docHubInventory{
		{hub: "README.md", role: "documentation table", member: docHubMembersDocs},
		{
			hub:    "AGENTS.md",
			role:   "skill table",
			member: docHubMembersSkills,
			exempt: map[string]string{
				".agents/skills/go-practices/SKILL.md":      "exempt members stay unlisted on purpose",
				".agents/skills/removed-practices/SKILL.md": "the exemption outlived its file",
			},
		},
	}

	// A tree without a hub file claims no inventory, so the check skips it.
	got, err := checkHubInventories(root, inventories)
	if err != nil {
		t.Fatalf("checkHubInventories: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("checkHubInventories =\n%v\nwant no findings for a tree without hubs", got)
	}

	writeTestFile(t, root, "README.md", "[guide](docs/guide.md)\n[template](.github/pull_request_template.md)\n[agents](AGENTS.md)\n")
	writeTestFile(t, root, "AGENTS.md", "[go](.agents/skills/go-practices/SKILL.md)\n")
	writeTestFile(t, root, ".agents/skills/go-practices/SKILL.md", "# Go\n")
	got, err = checkHubInventories(root, inventories)
	if err != nil {
		t.Fatalf("checkHubInventories: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "README.md", Message: "the documentation table omits docs/lone.md; link it, remove the file, or exempt it with a reason"},
		{File: "AGENTS.md", Message: "the skill table exempts .agents/skills/removed-practices/SKILL.md, but no such file exists"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("checkHubInventories =\n%v\nwant\n%v", got, want)
	}

	// A repository path span lists a member just as a relative link does, and an exempt member
	// may stay unlisted.
	writeTestFile(t, root, "README.md", "[guide](docs/guide.md)\n[template](.github/pull_request_template.md)\n[agents](AGENTS.md)\n`docs/lone.md`\n")
	got, err = checkHubInventories(root, inventories)
	if err != nil {
		t.Fatalf("checkHubInventories: %v", err)
	}
	want = want[1:]
	if !slices.Equal(got, want) {
		t.Fatalf("checkHubInventories =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesRequiresEveryHeadingInTheTableOfContents(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/toc.md", strings.Join([]string{
		"# Page",
		"",
		"## Contents",
		"",
		docTOCBegin,
		"- [Steps](#steps)",
		docTOCEnd,
		"",
		"## Steps",
		"",
		"## Steps",
		"",
		"### Detail",
		"",
		"#### A heading of level 4 needs no entry",
		"",
		docTOCBegin,
		"- [Absent](#absent)",
		docTOCEnd,
	}, "\n"))
	writeTestFile(t, root, "docs/plain.md", "# Plain\n\n## No table of contents\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/toc.md", Line: 18, Message: "anchor #absent does not exist in docs/toc.md"},
		{File: "docs/toc.md", Line: 11, Message: `heading "Steps" lacks an entry between <!-- toc:begin --> and <!-- toc:end -->`},
		{File: "docs/toc.md", Line: 13, Message: `heading "Detail" lacks an entry between <!-- toc:begin --> and <!-- toc:end -->`},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesHandlesNestedLinksLongFencesAndSymbols(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/page.md", strings.Join([]string{
		"# Page",
		"",
		"## Contents",
		"",
		docTOCBegin,
		"- [Steps](other.md#steps)",
		docTOCEnd,
		"",
		"## Steps",
		"",
		"[![badge](badge.svg)](gone.md)",
		"",
		"````text",
		"```",
		"[inside](gone.md) `pkg/gone/a.go`",
		"```",
		"````",
		"`code` starts a line that holds [outside](gone.md)",
		"",
		"`pkg/fd.HostHandle` `pkg/real.go` `ext/present/x.go` `ext/gone/x.go`",
	}, "\n"))
	writeTestFile(t, root, "docs/other.md", "# Other\n\n## Steps\n")
	writeTestFile(t, root, "docs/badge.svg", "<svg/>\n")
	writeTestFile(t, root, "pkg/fd/fd.go", "package fd\n")
	writeTestFile(t, root, "ext/present/x.go", "package x\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/page.md", Line: 11, Message: "link target gone.md does not exist"},
		{File: "docs/page.md", Line: 18, Message: "link target gone.md does not exist"},
		{File: "docs/page.md", Line: 20, Message: "repository path pkg/real.go does not exist"},
		{File: "docs/page.md", Line: 20, Message: "repository path ext/gone/x.go does not exist"},
		{File: "docs/page.md", Line: 9, Message: `heading "Steps" lacks an entry between <!-- toc:begin --> and <!-- toc:end -->`},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckEnvVarDocsRequiresEverySourceFileToNameTheVariable(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/environment.md", strings.Join([]string{
		"# Environment Variables",
		"",
		"| Variable | Effect | Default | Source |",
		"| :--- | :--- | :--- | :--- |",
		"| `GVX_PRESENT` | Does something. | Off | `pkg/a/a.go` |",
		"| `GVX_GONE` | Does nothing. | Off | `pkg/a/b.go` |",
		"| `GVX_PREFIX` | A dead prefix of a longer name. | Off | `pkg/a/a.go` |",
		"| `GVX_SHARED` | One file of three lacks the name. | Off | `pkg/a/a.go`, `pkg/a/c.go`, `pkg/a/d.go` |",
		"| `GVX_ALIAS` | One file defines a constant and another reads it. | Off | `pkg/a/e.go`, `pkg/a/f.go` |",
		"| `GVX_SHELL` | A script reads the shell form. | Off | `scripts/x.sh` |",
		"| `GVX_TYPED` | One file defines a typed constant and another reads it. | Off | `pkg/a/g.go`, `pkg/a/h.go` |",
		"| `GVX_COMMENT` | A file names the variable in a comment only and still passes. | Off | `pkg/a/i.go` |",
	}, "\n"))
	writeTestFile(t, root, "pkg/a/a.go", "package a\n\nvar present = os.Getenv(\"GVX_PRESENT\")\n")
	writeTestFile(t, root, "pkg/a/a_test.go", "package a\n\nvar longer = os.Getenv(\"GVX_PREFIX_LONGER\")\n")
	writeTestFile(t, root, "pkg/a/c.go", "package a\n\nconst envShared = \"GVX_SHARED\"\n")
	writeTestFile(t, root, "pkg/a/d.go", "package d\n")
	writeTestFile(t, root, "pkg/a/e.go", "package a\n\nconst EnvAlias = \"GVX_ALIAS\"\n")
	writeTestFile(t, root, "pkg/a/f.go", "package a\n\nvar alias = os.Getenv(EnvAlias)\n")
	writeTestFile(t, root, "scripts/x.sh", ": \"${GVX_SHELL:-1}\"\n")
	writeTestFile(t, root, "pkg/a/g.go", "package a\n\nconst envTyped string = \"GVX_TYPED\"\n")
	writeTestFile(t, root, "pkg/a/h.go", "package a\n\nvar typed = os.Getenv(envTyped)\n")
	writeTestFile(t, root, "pkg/a/i.go", "package a\n\n// GVX_COMMENT appears in this comment only.\nvar other = 1\n")
	writeTestFile(t, root, "docs/other.md", "Only documentation names GVX_GONE.\n")

	got, err := CheckEnvVarDocs(root)
	if err != nil {
		t.Fatalf("CheckEnvVarDocs: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/environment.md", Line: 6, Message: "variable GVX_GONE is not named by every file of its Source cell"},
		{File: "docs/environment.md", Line: 7, Message: "variable GVX_PREFIX is not named by every file of its Source cell"},
		{File: "docs/environment.md", Line: 8, Message: "variable GVX_SHARED is not named by every file of its Source cell"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckEnvVarDocs =\n%v\nwant\n%v", got, want)
	}
}

func TestRunDocCheckAndIndexNeedNoAllowlist(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "README.md", "[ok](docs/ok.md) `pkg/real/x.go`\n[environment](docs/environment.md)\n")
	writeTestFile(t, root, "docs/ok.md", "# OK\n")
	writeTestFile(t, root, "docs/environment.md", "| Variable | Effect | Default | Source |\n| :--- | :--- | :--- | :--- |\n| `GVX_ONE` | Does something. | Off | `pkg/real/x.go` |\n")
	writeTestFile(t, root, "pkg/real/x.go", "package real\n\nvar one = os.Getenv(\"GVX_ONE\")\n")
	if _, stderr, err := runTool(t, "-mode=doccheck", "-root", root); err != nil || stderr != "" {
		t.Fatalf("doccheck without an allowlist: err=%v stderr=%q", err, stderr)
	}
	if _, _, err := runTool(t, "-mode=index", "-root", root); err != nil {
		t.Fatalf("index without an allowlist: %v", err)
	}
}

func TestCheckDocReferencesReadsTheFormsItClaimsToRead(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/forms.md", strings.Join([]string{
		"\ufeff# Forms",
		"",
		"## Contents",
		"",
		docTOCBegin,
		"- [Plain heading](#plain-heading)",
		"- [Underlined heading](#underlined-heading)",
		docTOCEnd,
		"",
		"## Plain heading",
		"",
		"<!-- A comment with [a link](gone.md) and `pkg/gone/x.go`. -->",
		"",
		"Text before a comment <!-- starts here [gone](gone.md)",
		"and [continues](gone.md) here --> and ends.",
		"",
		"    [indented code](gone.md) with `pkg/gone/x.go`",
		"",
		"- An item whose continuation is",
		"      [indented further](present_(one).md).",
		"",
		"> ```sh",
		"> [quoted fence](gone.md)",
		"> ```",
		"",
		"[nested parentheses](present_(one).md), [a rooted path](/docs/present_(one).md), and [the title](#forms)",
		"",
		"Underlined heading",
		"====================",
		"",
		"---",
	}, "\n"))
	writeTestFile(t, root, "docs/present_(one).md", "# Present\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("CheckDocReferences reported valid Markdown:\n%v", got)
	}
}

func TestCheckDocReferencesResolvesTheEntriesOfATableAgainstItsDirectoryHeader(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/map.md", strings.Join([]string{
		"| Files in `pkg/real/` | Role |",
		"| :--- | :--- |",
		"| `x.go`, `gone.go`, `x_*.go`, `sub/y.go`, `meson.build`, `tools/`, `x.go/`, `real.Config`, `linux/amd64` | The role column names `notes.md` and `extra/`, which are no entries. |",
		"",
		"| Files | Role |",
		"| :--- | :--- |",
		"| `x.go`, `gone.go` | Without a directory, a bare Go name must exist somewhere in the repository. |",
		"",
		"| Registered in `pkg/real/` | Role |",
		"| :--- | :--- |",
		"| `x.go`, `registered.go` | Another wording of the header names the same directory, and the entry is missing. |",
		"",
		"| File in `pkg/real/` | Role |",
		"| :--- | :--- |",
		"| `single.go` | The third wording names the directory as well. |",
		"",
		"| Self-test in `New` | Time |",
		"| :--- | :--- |",
		"| `meson.build` | A header of another kind names no directory, so the entry stays unchecked. |",
		"",
		"Prose names `x.go`, `missing.go`, and `notes.md`.",
	}, "\n"))
	writeTestFile(t, root, "pkg/real/x.go", "package real\n")
	writeTestFile(t, root, "pkg/real/sub/y.go", "package sub\n")
	writeTestFile(t, root, "pkg/other/gone.go", "package other\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/map.md", Line: 3, Message: "repository path pkg/real/gone.go does not exist"},
		{File: "docs/map.md", Line: 3, Message: "repository path pkg/real/meson.build does not exist"},
		{File: "docs/map.md", Line: 3, Message: "repository path pkg/real/tools/ does not exist"},
		{File: "docs/map.md", Line: 3, Message: "repository path pkg/real/x.go/ is not a directory"},
		{File: "docs/map.md", Line: 11, Message: "repository path pkg/real/registered.go does not exist"},
		{File: "docs/map.md", Line: 15, Message: "repository path pkg/real/single.go does not exist"},
		{File: "docs/map.md", Line: 21, Message: "no Go or assembly file named missing.go exists in the repository"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesReadsTheProseOfAListItemAndSkipsItsCode(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/list.md", strings.Join([]string{
		"- An item whose next line is indented like code,",
		"      but continues the paragraph with [a link](gone.md).",
		"",
		"      [indented code](gone.md) follows a blank line inside the item.",
		"",
		"  A paragraph of the item with [a link](gone.md),",
		"and its lazy line with [another](gone.md).",
		"",
		"A paragraph of the page",
		"    continues with [a link](gone.md), because code cannot interrupt it.",
		"",
		"    [indented code](gone.md) follows a blank line.",
	}, "\n"))

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/list.md", Line: 2, Message: "link target gone.md does not exist"},
		{File: "docs/list.md", Line: 6, Message: "link target gone.md does not exist"},
		{File: "docs/list.md", Line: 7, Message: "link target gone.md does not exist"},
		{File: "docs/list.md", Line: 10, Message: "link target gone.md does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestRunDocCheckFailsOnADirectoryWithoutDocumentation(t *testing.T) {
	if _, _, err := runTool(t, "-mode=doccheck", "-root", t.TempDir()); err == nil || !strings.Contains(err.Error(), "no documentation below") {
		t.Fatalf("doccheck of an empty directory: err=%v, want a missing-documentation error", err)
	}
}

func TestCheckDocReferencesReadsAFileWithCarriageReturns(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/windows.md", strings.Join([]string{
		"# Title",
		"",
		"## Contents",
		"",
		docTOCBegin,
		"- [Files](#files)",
		docTOCEnd,
		"",
		"## Files",
		"",
		"| Files in `pkg/real/` | Role |",
		"| :--- | :--- |",
		"| `x.go` | One file. |",
		"",
		"A [link](other.md#target) and a [broken one](gone.md).",
	}, "\r\n"))
	writeTestFile(t, root, "docs/other.md", "# Other\r\n\r\n## Target\r\n")
	writeTestFile(t, root, "pkg/real/x.go", "package real\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/windows.md", Line: 15, Message: "link target gone.md does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesReadsSetextHeadingsAtTheirCommonMarkLevels(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/setext.md", strings.Join([]string{
		"A title",
		"=========",
		"",
		"## Contents",
		"",
		docTOCBegin,
		"- [Sub heading](#sub-heading)",
		docTOCEnd,
		"",
		"Sub heading",
		"----------",
		"",
		"Underlined detail",
		"------------------",
	}, "\n"))
	writeTestFile(t, root, "docs/twolines.md", strings.Join([]string{
		"## Contents",
		"",
		docTOCBegin,
		"- [Line one line two](#line-one-line-two)",
		docTOCEnd,
		"",
		"Line one",
		"line two",
		"=====",
	}, "\n"))

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	// The title of level 1 needs no entry. The underline of dashes makes a heading of level 2.
	want := []DocReferenceViolation{
		{File: "docs/setext.md", Line: 13, Message: `heading "Underlined detail" lacks an entry between <!-- toc:begin --> and <!-- toc:end -->`},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesSkipsAFenceThatOpensOnAListItemLine(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/item.md", strings.Join([]string{
		"- ```sh",
		"  [inside the fence](gone.md) with `pkg/gone/x.go`",
		"  ```",
		"- [outside](gone.md)",
	}, "\n"))

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/item.md", Line: 4, Message: "link target gone.md does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestRunRejectsCheckOutsideTheIndexMode(t *testing.T) {
	for _, mode := range []string{"doccheck", "audit"} {
		if _, _, err := runTool(t, "-mode="+mode, "-check", "-root", t.TempDir()); err == nil || !strings.Contains(err.Error(), "-check applies to -mode=index only, not to -mode="+mode) {
			t.Fatalf("-mode=%s -check: err=%v, want a rejected flag", mode, err)
		}
	}
}

func TestCheckEnvVarDocsFindsAReaderThatARowLacks(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/environment.md", strings.Join([]string{
		"# Environment Variables",
		"",
		"| Variable | Effect | Default | Source |",
		"| :--- | :--- | :--- | :--- |",
		"| `GVX_LISTED` | Three files read it and nine more are missing. | Off | `pkg/a/a.go`, `pkg/b/b.go`, `scripts/s.sh` |",
		"| `GVX_COMMENT` | A file names the variable in a comment only. | Off | `pkg/a/a.go` |",
		"| `GVX_FIRST` | One of two packages declares a constant with the same identifier. | Off | `pkg/p1/p1.go` |",
		"| `GVX_SECOND` | The other package declares it, and a third file reads that one. | Off | `pkg/p2/p2.go`, `pkg/use/u.go` |",
		"| `GVX_EMPTY` | The Source cell is empty. | Off |  |",
	}, "\n"))
	writeTestFile(t, root, "pkg/a/a.go", "package a\n\nconst EnvListed = \"GVX_LISTED\"\n\n// GVX_COMMENT appears in this comment only.\nvar other = 1\n")
	writeTestFile(t, root, "pkg/b/b.go", "package b\n\nimport \"pkg/a\"\n\nvar throughConstant = os.Getenv(a.EnvListed)\n")
	writeTestFile(t, root, "scripts/s.sh", ": \"${GVX_LISTED:-1}\"\n")
	writeTestFile(t, root, "pkg/c/c.go", "package c\n\nvar direct = os.Getenv(\"GVX_LISTED\")\n")
	// A variable without a row may have readers in test code and in test data only.
	writeTestFile(t, root, "pkg/d/d_test.go", "package d\n\n// os.Getenv(\"GVX_LISTED\") in a comment is no read.\n/* os.Getenv(\"GVX_LISTED\") in a block comment is no read either. */\nvar unlisted = os.Getenv(\"GVX_UNLISTED\")\n")
	writeTestFile(t, root, "pkg/g/g.go", "package g\n\nvar unlisted = os.Getenv(\"GVX_UNLISTED\")\n")
	writeTestFile(t, root, "pkg/g/h_test.go", "package g\n\nvar inTest = os.Getenv(\"GVX_UNLISTED_IN_TEST\")\n")
	writeTestFile(t, root, "pkg/g/testdata/asset.sh", "test -n \"${GVX_UNLISTED_ASSET:-}\"\n")
	writeTestFile(t, root, "pkg/g/probe.go", "package g\n\nvar probe = os.Getenv(\"GVX_LOCKDOWNPROBE_CHILD\")\n")
	writeTestFile(t, root, "pkg/e/e.go", "package e\n\nvar envListed = \"GVX_LISTED\"\n\nvar throughVariable = os.Getenv(envListed)\n")
	writeTestFile(t, root, "pkg/f/f.go", "package f\n\nvar literal = \"/* a string, not a comment */\"\nvar hidden = os.Getenv(\"GVX_LISTED\")\n")
	writeTestFile(t, root, "pkg/p1/p1.go", "package p1\n\nconst EnvSame = \"GVX_FIRST\"\n")
	writeTestFile(t, root, "pkg/p2/p2.go", "package p2\n\nconst EnvSame = \"GVX_SECOND\"\n")
	writeTestFile(t, root, "pkg/use/u.go", "package use\n\nimport \"pkg/p2\"\n\nvar chosen = os.Getenv(p2.EnvSame)\n")
	writeTestFile(t, root, "scripts/p.sh", "printenv GVX_LISTED | grep -q .\n")
	writeTestFile(t, root, "scripts/q.bash", "printenv GVX_LISTED | grep -q .\n")
	writeTestFile(t, root, "scripts/r.ps1", "if ($env:GVX_LISTED) { Write-Output $env:GVX_LISTED }\n")
	writeTestFile(t, root, "scripts/d.ts", "const value = Deno.env.get(\"GVX_LISTED\");\n")
	writeTestFile(t, root, "tools/p.py", "import os\n\nvalue = os.getenv(\"GVX_LISTED\")\n")
	writeTestFile(t, root, ".github/scripts/s.sh", "test -n \"${GVX_LISTED:-}\"\n")

	got, err := CheckEnvVarDocs(root)
	if err != nil {
		t.Fatalf("CheckEnvVarDocs: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by .github/scripts/s.sh, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by pkg/c/c.go, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by pkg/e/e.go, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by pkg/f/f.go, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by scripts/d.ts, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by scripts/p.sh, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by scripts/q.bash, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by scripts/r.ps1, which the row lacks"},
		{File: "docs/environment.md", Line: 5, Message: "variable GVX_LISTED is read by tools/p.py, which the row lacks"},
		{File: "docs/environment.md", Line: 9, Message: "variable GVX_EMPTY is not named by every file of its Source cell"},
		{File: "docs/environment.md", Message: "variable GVX_UNLISTED is read by pkg/g/g.go, but the page has no row for it"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckEnvVarDocs =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesReportsAFenceOrCommentThatStaysOpen(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/open.md", "# Open\n\n```sh\n[hidden](gone.md)")
	writeTestFile(t, root, "docs/comment.md", "# Comment\n\n<!-- a comment without an end\n[hidden](gone.md)")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/comment.md", Line: 4, Message: "an unclosed HTML comment hides the rest of the file from the check"},
		{File: "docs/open.md", Line: 4, Message: "an unclosed code fence hides the rest of the file from the check"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesReadsALineThatStartsWithACodeSpan(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/span.md", strings.Join([]string{
		"```span``` of three backticks opens no fence, so [this link](gone.md) is read.",
		"",
		"- ```span``` of an item opens no fence either, and `pkg/gone/x.go` is a path.",
		"",
		"A marker in a code span `<!--` opens no comment, so [this link](gone.md) is read.",
		"",
		"    [indented code](gone.md) follows a blank line.",
	}, "\n"))

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/span.md", Line: 1, Message: "link target gone.md does not exist"},
		{File: "docs/span.md", Line: 3, Message: "repository path pkg/gone/x.go does not exist"},
		{File: "docs/span.md", Line: 5, Message: "link target gone.md does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesReadsNoSetextHeadingInsideAListItem(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/lazy.md", strings.Join([]string{
		"## Contents",
		"",
		docTOCBegin,
		"- [Steps](#steps)",
		docTOCEnd,
		"",
		"- An item with",
		"a lazy line",
		"---",
		"",
		"## Steps",
	}, "\n"))

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("CheckDocReferences reported valid Markdown:\n%v", got)
	}
}

func TestCheckDocReferencesReadsTheMarkdownOfTheExtensionDirectory(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "ext/workers/README.md", "[gone](gone.md)\n")
	writeTestFile(t, root, ".agents/skills/x/SKILL.md", "[gone](gone.md) `foo.go`\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	// The skills name hypothetical files, so their Markdown stays unchecked.
	want := []DocReferenceViolation{
		{File: "ext/workers/README.md", Line: 1, Message: "link target gone.md does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesIgnoresAFenceInsideAnOpenComment(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/comment.md", strings.Join([]string{
		"<!--",
		"```",
		"-->",
		"Prose with [broken](gone.md).",
		"```",
		"Prose with [broken2](gone.md).",
		"-->",
		"Prose with [ok](present.md).",
		"```",
	}, "\n"))
	writeTestFile(t, root, "docs/present.md", "# Present\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	// The comment ends on the third line, so its fence marker is text. The fifth line opens
	// a fence that hides the lines up to the last one.
	want := []DocReferenceViolation{
		{File: "docs/comment.md", Line: 4, Message: "link target gone.md does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesSkipsAFileNameInsideTheTextOfAnExternalLink(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/external.md", "An external gist holds [`reset-episode.sh` and `rl_rollout_pool.go`](https://gist.github.com/x) and names `missing.go`.\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/external.md", Line: 1, Message: "no Go or assembly file named missing.go exists in the repository"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesReadsAnEscapedBacktickAndSkipsASymbolReference(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/escape.md", "An escaped \\` backtick precedes `pkg/gone/x.go`, and `pkg/gvx/New` names a symbol.\n")
	writeTestFile(t, root, "pkg/gvx/config.go", "package gvx\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/escape.md", Line: 1, Message: "repository path pkg/gone/x.go does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesIgnoresTheRootCloneOfTheUpstreamRepository(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/clone.md", "Prose names `only_xplat.go`.\n")
	writeTestFile(t, root, "upstream/pkg/real/only_xplat.go", "package real\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/clone.md", Line: 1, Message: "no Go or assembly file named only_xplat.go exists in the repository"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesReportsAMissingFileWhoseNameStartsWithACapital(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/caps.md", "`android/sample/AndroidManifest.xml` is missing, `pkg/real/CAPS.md` exists, `pkg/gvx/New` names a symbol, and `pkg/deleted/New` lacks its dir.\n")
	writeTestFile(t, root, "pkg/real/CAPS.md", "# Caps\n")
	writeTestFile(t, root, "pkg/gvx/doc.go", "package gvx\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/caps.md", Line: 1, Message: "repository path android/sample/AndroidManifest.xml does not exist"},
		{File: "docs/caps.md", Line: 1, Message: "repository path pkg/deleted/New does not exist"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckDocReferencesTreatsAnIndentedFenceMarkerAsCode(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/indented.md", "Text.\n\n    ```sh\n    [inside](gone.md)\n\n```sh\n\t[tab indented](gone.md)\n```\n")

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("CheckDocReferences reported valid Markdown:\n%v", got)
	}
}

func TestCheckDocReferencesHandlesBackslashCodeSpansDiffFencesParentEscapesAndColumns(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "pkg/alpha/a.go", "package alpha\n")
	writeTestFile(t, root, "pkg/beta/b.go", "package beta\n")
	writeTestFile(t, root, "docs/peer.md", "# Peer\n")
	writeTestFile(t, root, "docs/edge.md", strings.Join([]string{
		"Windows path `C:\\dir\\` precedes [broken](gone.md).",
		"",
		"10. ```diff",
		"    - ```",
		"    [inside](gone.md)",
		"    ```",
		"",
		"Escape [outside](../../outside.md) and wrong case [peer](Peer.md).",
		"",
		"| Flag | Notes | Registered in `pkg/alpha` |",
		"| :--- | :--- | :--- |",
		"| `--platform=linux/ARCH` | Uses `b.go` | `a.go` |",
		"| `--missing` |ok | `missing.go` |",
		"",
		"<!-- toc:begin -->",
		"- [Missing End](#missing-end)",
		"",
		"## Missing End",
	}, "\n"))

	got, err := CheckDocReferences(root + string(filepath.Separator))
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	want := []DocReferenceViolation{
		{File: "docs/edge.md", Line: 1, Message: "link target gone.md does not exist"},
		{File: "docs/edge.md", Line: 8, Message: "link target ../../outside.md does not exist"},
		{File: "docs/edge.md", Line: 8, Message: "link target Peer.md does not exist"},
		{File: "docs/edge.md", Line: 13, Message: "repository path pkg/alpha/missing.go does not exist"},
		{File: "docs/edge.md", Line: 15, Message: "an unclosed <!-- toc:begin --> marker lacks a matching <!-- toc:end -->"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckDocReferences =\n%v\nwant\n%v", got, want)
	}
}

func TestCheckEnvVarDocsASTAndShellEdgeCases(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/environment.md", strings.Join([]string{
		"# Environment Variables",
		"",
		"```markdown",
		"| `GVX_EXAMPLE_IN_FENCE` | Ignored | Off | `pkg/gone/x.go` |",
		"```",
		"",
		"| Variable | Effect | Default | Source |",
		"| :--- | :--- | :--- | :--- |",
		"| `GVX_REAL` | Real variable. | Off | `pkg/foo/a.go`, `pkg/bar/b.go`, `scripts/check.sh` |",
	}, "\n"))
	writeTestFile(t, root, "pkg/foo/a.go", "package foo\n\ntype envKey string\n\nconst Key envKey = \"GVX_REAL\"\n")
	writeTestFile(t, root, "pkg/foo/z_test.go", "package foo_test\n\nimport \"os\"\n\nvar _ = os.Getenv(\"PATH\")\n")
	writeTestFile(t, root, "pkg/bar/b.go", "package bar\n\nimport (\n\t\"os\"\n\tf \"example.com/repo/pkg/foo\"\n)\n\nvar _ = os.Getenv(f.Key)\n")
	writeTestFile(t, root, "pkg/bar/local.go", "package bar\n\nimport \"os\"\n\nfunc helper() string {\n\tkey := \"GVX_LOCAL_ONLY\"\n\treturn os.Getenv(key)\n}\n")
	writeTestFile(t, root, "scripts/check.sh", "case \"$p\" in /*) : ;; esac\nx=${y#*/}\nif [ \"${#GVX_REAL}\" -gt 0 ]; then :; fi\n")
	writeTestFile(t, root, "vendor/lib/v.go", "package lib\n\nimport \"os\"\n\nvar _ = os.Getenv(\"GVX_VENDORED\")\n")
	writeTestFile(t, root, "build/gpu/tool.sh", "echo \"$GVX_BUILD_ARTIFACT\"\n")

	got, err := CheckEnvVarDocs(root + string(filepath.Separator))
	if err != nil {
		t.Fatalf("CheckEnvVarDocs: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("CheckEnvVarDocs unexpected violations:\n%v", got)
	}
}

func TestRunDocCheckFailsWithoutEnvironmentRows(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/ok.md", "# OK\n")
	if _, _, err := runTool(t, "-mode=doccheck", "-root", root); err == nil || !strings.Contains(err.Error(), "docs/environment.md is missing") {
		t.Fatalf("doccheck without the environment page: err=%v, want a missing-page error", err)
	}
	writeTestFile(t, root, "docs/environment.md", "| Variable | Effect | Default | Source |\n| :--- | :--- | :--- | :--- |\n| GVX_ONE | Does something. | Off | `pkg/real/x.go` |\n")
	if _, _, err := runTool(t, "-mode=doccheck", "-root", root); err == nil || !strings.Contains(err.Error(), "holds no table row") {
		t.Fatalf("doccheck with a page that holds no row: err=%v, want a missing-row error", err)
	}
}

func TestCheckEnvVarDocsIgnoresABarePrefix(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/environment.md", "| Variable | Effect | Default | Source |\n| :--- | :--- | :--- | :--- |\n| `GVX_ONE` | Does something. | Off | `pkg/real/x.go` |\n")
	writeTestFile(t, root, "pkg/real/x.go", "package real\n\nimport \"os\"\n\nvar joined = os.Getenv(\"GVX_\" + \"TWO\")\nvar bare = os.Getenv(\"GVX_\")\nvar one = os.Getenv(\"GVX_ONE\")\n")

	got, err := CheckEnvVarDocs(root)
	if err != nil {
		t.Fatalf("CheckEnvVarDocs: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("CheckEnvVarDocs reported a bare prefix as a variable:\n%v", got)
	}
}

func TestTier2IndexEscapedBracketsRoundTripWithDocCheck(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/architecture.md", "# Arch\n\n## 2.2 Three-Tier Upstream Isolation Model\n")
	writeTestFile(t, root, "pkg/sync/foo_xplat.go", "// Package sync links [ref](gone.md) and calls handlers[0](ctx).\npackage sync\n")

	entries, err := CollectTier2Index(root)
	if err != nil {
		t.Fatalf("CollectTier2Index: %v", err)
	}
	writeTestFile(t, root, "docs/tier2-index.md", string(RenderTier2Index(entries)))

	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("CheckDocReferences rejected RenderTier2Index output:\n%v", got)
	}
}

func TestDocCheckSlugsCollisionsQuotedHeadingsFencesAndMultiNameEnv(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "docs/page.md", strings.Join([]string{
		"# Title",
		"",
		"<!-- toc:begin -->",
		"- [Foo](#foo)",
		"- [Foo 1](#foo-1)",
		"- [Foo](#foo-2)",
		"- [Using `<name>`](#using-name)",
		"- [Quoted](#quoted)",
		"<!-- toc:end -->",
		"",
		"## Foo",
		"## Foo 1",
		"## Foo",
		"## Using `<name>`",
		"> ## Quoted",
		"",
		"```markdown",
		"> ```",
		"[inside-fence](gone.md)",
		"```",
	}, "\n"))
	got, err := CheckDocReferences(root)
	if err != nil {
		t.Fatalf("CheckDocReferences: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("CheckDocReferences unexpected violations:\n%v", got)
	}

	writeTestFile(t, root, "docs/environment.md", strings.Join([]string{
		"| Variable | Effect | Default | Source |",
		"| :--- | :--- | :--- | :--- |",
		"| `GVX_MULTI_A` | First. | Off | `pkg/a/a.go`, `pkg/b/b.go` |",
		"| `GVX_MULTI_B` | Second. | Off | `pkg/a/a.go`, `pkg/b/b.go` |",
	}, "\n"))
	writeTestFile(t, root, "pkg/a/a.go", "package a\n\nconst EnvA, EnvB = \"GVX_MULTI_A\", \"GVX_MULTI_B\"\n")
	writeTestFile(t, root, "pkg/b/b.go", "package b\n\nimport (\n\t\"os\"\n\t\"example.com/repo/pkg/a\"\n)\n\nvar _ = os.Getenv(a.EnvA) + os.Getenv(a.EnvB)\n")
	writeTestFile(t, root, "pkg/c/c.go", "package c\n\nimport \"os\"\n\ntype holder struct{ EnvA string }\n\nfunc f(a holder) string { return os.Getenv(a.EnvA) }\n")

	envGot, err := CheckEnvVarDocs(root)
	if err != nil {
		t.Fatalf("CheckEnvVarDocs: %v", err)
	}
	if len(envGot) != 0 {
		t.Fatalf("CheckEnvVarDocs unexpected violations:\n%v", envGot)
	}
}
