package main

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestValidateReleaseTagUnconditionalCounter(t *testing.T) {
	t.Parallel()

	existing := []string{
		"v0.5.2",
		"v0.35.10002026113000",
		"v0.36.10002026113000",
	}

	t.Run("same_minor_same_upstream_increments_counter", func(t *testing.T) {
		t.Parallel()
		v, err := validateReleaseTag("v0.36.10012026113000", existing, "release-20261130.0")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v.Counter != 1 {
			t.Fatalf("Counter = %d, want 1", v.Counter)
		}
	})

	t.Run("same_minor_new_upstream_still_increments_counter", func(t *testing.T) {
		t.Parallel()
		v, err := validateReleaseTag("v0.36.10012026120700", existing, "release-20261207.0")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v.Counter != 1 || v.UpstreamDate != "20261207" || v.UpstreamSuffix != "00" {
			t.Fatalf("parsed = %+v, want counter=1 upstream=2026120700", v)
		}
	})

	t.Run("same_minor_new_upstream_rejects_counter_reset_to_1000", func(t *testing.T) {
		t.Parallel()
		_, err := validateReleaseTag("v0.36.10002026120700", existing, "release-20261207.0")
		if !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("err = %v, want %v", err, errVersionCounterRule)
		}
	})

	t.Run("same_minor_rejects_skipped_counter", func(t *testing.T) {
		t.Parallel()
		_, err := validateReleaseTag("v0.36.10022026120700", existing, "release-20261207.0")
		if !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("err = %v, want %v", err, errVersionCounterRule)
		}
	})

	t.Run("same_minor_sequential_1000_1001_1002", func(t *testing.T) {
		t.Parallel()
		with1001 := append(append([]string(nil), existing...), "v0.36.10012026120700")
		v, err := validateReleaseTag("v0.36.10022026120701", with1001, "release-20261207.1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v.Counter != 2 || v.UpstreamSuffix != "01" {
			t.Fatalf("parsed = %+v, want counter=2 suffix=01", v)
		}
	})

	t.Run("same_minor_rejects_upstream_date_regression", func(t *testing.T) {
		t.Parallel()
		_, err := validateReleaseTag("v0.36.10012026112300", existing, "release-20261123.0")
		if !errors.Is(err, errVersionUpstreamRule) {
			t.Fatalf("err = %v, want %v", err, errVersionUpstreamRule)
		}
	})

	t.Run("new_minor_resets_counter_to_1000", func(t *testing.T) {
		t.Parallel()
		v, err := validateReleaseTag("v0.37.10002026120700", existing, "release-20261207.0")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if v.Minor != 37 || v.Counter != 0 {
			t.Fatalf("parsed = %+v, want minor=37 counter=0", v)
		}
	})

	t.Run("new_minor_rejects_nonzero_counter", func(t *testing.T) {
		t.Parallel()
		_, err := validateReleaseTag("v0.37.10012026120700", existing, "release-20261207.0")
		if !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("err = %v, want %v", err, errVersionCounterRule)
		}
	})

	t.Run("new_minor_rejects_skipped_minor", func(t *testing.T) {
		t.Parallel()
		_, err := validateReleaseTag("v0.38.10002026120700", existing, "release-20261207.0")
		if !errors.Is(err, errVersionSeriesRule) {
			t.Fatalf("err = %v, want %v", err, errVersionSeriesRule)
		}
	})

	t.Run("new_tag_rejects_older_minor_series", func(t *testing.T) {
		t.Parallel()
		_, err := validateReleaseTag("v0.35.10012026120700", existing, "release-20261207.0")
		if !errors.Is(err, errVersionSeriesRule) {
			t.Fatalf("err = %v, want %v", err, errVersionSeriesRule)
		}
	})

	t.Run("major_increment_rules", func(t *testing.T) {
		t.Parallel()
		if v, err := validateReleaseTag("v1.0.10002026120700", existing, "release-20261207.0"); err != nil || v.Major != 1 || v.Minor != 0 || v.Counter != 0 {
			t.Fatalf("v1.0.1000 = (%+v, %v), want major=1 minor=0 counter=0", v, err)
		}
		if _, err := validateReleaseTag("v1.1.10002026120700", existing, "release-20261207.0"); !errors.Is(err, errVersionSeriesRule) {
			t.Fatalf("v1.1.1000 err = %v, want %v", err, errVersionSeriesRule)
		}
		if _, err := validateReleaseTag("v2.0.10002026120700", existing, "release-20261207.0"); !errors.Is(err, errVersionSeriesRule) {
			t.Fatalf("v2.0.1000 err = %v, want %v", err, errVersionSeriesRule)
		}
		if _, err := validateReleaseTag("v1.0.10012026120700", existing, "release-20261207.0"); !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("v1.0.1001 err = %v, want %v", err, errVersionCounterRule)
		}
	})

	t.Run("prerelease_sequences_on_same_and_new_minor", func(t *testing.T) {
		t.Parallel()
		if _, err := validateReleaseTag("v0.36.10012026120700-rc.1", existing, "release-20261207.0"); err != nil {
			t.Fatalf("same-minor rc.1 err = %v", err)
		}
		withRC := append(append([]string(nil), existing...), "v0.36.10012026120700-rc.1")
		if _, err := validateReleaseTag("v0.36.10012026120700-rc.2", withRC, "release-20261207.0"); err != nil {
			t.Fatalf("same-minor rc.2 err = %v", err)
		}
		if _, err := validateReleaseTag("v0.36.10012026120700", withRC, "release-20261207.0"); err != nil {
			t.Fatalf("final after prerelease err = %v", err)
		}
		if _, err := validateReleaseTag("v0.37.10002026120700-rc.1", existing, "release-20261207.0"); err != nil {
			t.Fatalf("new-minor rc.1 err = %v", err)
		}
		withNewMinorRC := append(append([]string(nil), existing...), "v0.37.10002026120700-rc.1")
		if _, err := validateReleaseTag("v0.37.10002026120700-rc.2", withNewMinorRC, "release-20261207.0"); err != nil {
			t.Fatalf("new-minor rc.2 err = %v", err)
		}
		if _, err := validateReleaseTag("v0.37.10002026120700", withNewMinorRC, "release-20261207.0"); err != nil {
			t.Fatalf("new-minor final after prerelease err = %v", err)
		}
		if _, err := validateReleaseTag("v0.36.10002026120700-rc.1", existing, "release-20261207.0"); !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("reused counter prerelease err = %v, want %v", err, errVersionCounterRule)
		}
	})

	t.Run("rerun_and_multitag_push_validate_in_sorted_position", func(t *testing.T) {
		t.Parallel()
		all := []string{
			"v0.35.10002026113000",
			"v0.36.10002026113000",
			"v0.36.10012026120700",
			"v0.36.10022026120700",
			"v0.37.10002026120700",
		}
		if _, err := validateReleaseTag("v0.36.10002026113000", all, "release-20261130.0"); err != nil {
			t.Fatalf("rerun existing earlier counter err = %v", err)
		}
		if _, err := validateReleaseTag("v0.36.10012026120700", all, "release-20261207.0"); err != nil {
			t.Fatalf("multitag push earlier tag err = %v", err)
		}
		if _, err := validateReleaseTag("v0.37.10002026120700", all, "release-20261207.0"); err != nil {
			t.Fatalf("latest existing tag err = %v", err)
		}
		withDup := append(append([]string(nil), existing...), "v0.36.10002026120700")
		if _, err := validateReleaseTag("v0.36.10002026120700", withDup, "release-20261207.0"); !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("already-pushed duplicate counter err = %v, want %v", err, errVersionCounterRule)
		}
		withGap := append(append([]string(nil), existing...), "v0.36.10022026120700")
		if _, err := validateReleaseTag("v0.36.10022026120700", withGap, "release-20261207.0"); !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("already-pushed skipped counter err = %v, want %v", err, errVersionCounterRule)
		}
		withInvertedUpstream := []string{
			"v0.35.10002026113000",
			"v0.35.10012026120700",
			"v0.36.10002026113000",
		}
		if _, err := validateReleaseTag("v0.35.10012026120700", withInvertedUpstream, "release-20261207.0"); !errors.Is(err, errVersionUpstreamRule) {
			t.Fatalf("already-pushed upstream inversion err = %v, want %v", err, errVersionUpstreamRule)
		}
		withBrokenEarlier := []string{
			"v0.34.10002026112300",
			"v0.34.10022026112300",
			"v0.35.10002026113000",
			"v0.36.10002026113000",
		}
		if _, err := validateReleaseTag("v0.36.10002026113000", withBrokenEarlier, "release-20261130.0"); !errors.Is(err, errVersionHistoryBroken) {
			t.Fatalf("already-pushed tag with broken earlier history err = %v, want %v", err, errVersionHistoryBroken)
		}
	})

	t.Run("corrupted_existing_history_rejected", func(t *testing.T) {
		t.Parallel()
		corrupt := []string{
			"v0.36.10002026113000",
			"v0.36.10002026120700",
		}
		if _, err := validateReleaseTag("v0.37.10002026120700", corrupt, "release-20261207.0"); !errors.Is(err, errVersionHistoryBroken) {
			t.Fatalf("corrupted history err = %v, want %v", err, errVersionHistoryBroken)
		}
	})

	t.Run("manifest_mismatch_and_format_rejected", func(t *testing.T) {
		t.Parallel()
		if _, err := validateReleaseTag("v0.37.10002026120700", existing, "release-20261130.0"); !errors.Is(err, errVersionUpstreamRule) {
			t.Fatalf("manifest mismatch err = %v, want %v", err, errVersionUpstreamRule)
		}
		if date, suffix, err := parseUpstreamReleaseTag("release-20261207.10"); err != nil || date != "20261207" || suffix != "10" {
			t.Fatalf("parseUpstreamReleaseTag(.10) = (%q, %q, %v)", date, suffix, err)
		}
		for _, badManifest := range []string{
			"release-20261207.00",
			"release-20261207.01",
			"release-20261207.100",
			"release-20261399.0",
			"20261207.0",
		} {
			if _, _, err := parseUpstreamReleaseTag(badManifest); !errors.Is(err, errVersionUpstreamRule) {
				t.Errorf("parseUpstreamReleaseTag(%q) err = %v, want %v", badManifest, err, errVersionUpstreamRule)
			}
		}
	})

	t.Run("invalid_formats_and_leading_zeros_rejected", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{
			"0.37.10002026120700",
			"v0.037.10002026120700",
			"v0.37.20002026120700",
			"v0.37.10002026139900",
			"v0.37.10002026120700-rc.01",
			"ext/v0.37.10002026120700",
		} {
			if _, err := validateReleaseTag(bad, existing, "release-20261207.0"); !errors.Is(err, errInvalidReleaseTag) {
				t.Errorf("validateReleaseTag(%q) err = %v, want %v", bad, err, errInvalidReleaseTag)
			}
		}
	})

	t.Run("counter_exhaustion_at_1999_rejected", func(t *testing.T) {
		t.Parallel()
		exhausted := make([]string, 0, 1000)
		for i := range 1000 {
			exhausted = append(exhausted, fmt.Sprintf("v0.36.1%03d2026113000", i))
		}
		_, err := validateReleaseTag("v0.36.10002026120700", exhausted, "release-20261207.0")
		if !errors.Is(err, errVersionCounterRule) {
			t.Fatalf("err = %v, want %v", err, errVersionCounterRule)
		}
		if _, err := validateReleaseTag("v0.37.10002026120700", exhausted, "release-20261207.0"); err != nil {
			t.Fatalf("next minor after 1999 err = %v", err)
		}
	})
}

func TestValidateReleaseHistoryErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		tags    []string
		wantErr error
	}{
		{
			name:    "non_1000_initial_counter",
			tags:    []string{"v0.6.10012026110200"},
			wantErr: errVersionCounterRule,
		},
		{
			name:    "duplicate_counter",
			tags:    []string{"v0.6.10002026110200", "v0.6.10002026110900"},
			wantErr: errVersionCounterRule,
		},
		{
			name:    "skipped_counter",
			tags:    []string{"v0.6.10002026110200", "v0.6.10022026110900"},
			wantErr: errVersionCounterRule,
		},
		{
			name:    "skipped_minor",
			tags:    []string{"v0.6.10002026110200", "v0.8.10002026110900"},
			wantErr: errVersionSeriesRule,
		},
		{
			name:    "upstream_stamp_regression",
			tags:    []string{"v0.6.10002026110900", "v0.6.10012026110200"},
			wantErr: errVersionUpstreamRule,
		},
		{
			name:    "malformed_post_v06_tag",
			tags:    []string{"v0.6.10002026110200", "v0.7.0"},
			wantErr: errInvalidReleaseTag,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := validateReleaseHistory(tc.tags)
			if !errors.Is(err, errVersionHistoryBroken) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("validateReleaseHistory(%v) err = %v, want %v and %v", tc.tags, err, errVersionHistoryBroken, tc.wantErr)
			}
		})
	}
}

func TestVersionCheckModeInGitRepo(t *testing.T) {
	isolateGit(t)
	repo := newGitRepo(t, map[string]string{
		"tools/upstream/sync_manifest.json": `{"release_tag": "release-20261207.0"}` + "\n",
	})
	gitCommitAll(t, repo, "initial")
	runGit(t, repo, "tag", "v0.5.2")
	runGit(t, repo, "tag", "v0.6.10002026110200")
	runGit(t, repo, "tag", "v0.6.10012026113000")
	runGit(t, repo, "tag", "ext/v0.6.10012026113000")

	stdout, _, err := runTool(t, "-mode=versioncheck", "-root", repo)
	if err != nil {
		t.Fatalf("dry-run versioncheck err = %v", err)
	}
	if !strings.Contains(stdout, "next_same_minor=v0.6.10022026120700") || !strings.Contains(stdout, "next_minor=v0.7.10002026120700") {
		t.Fatalf("unexpected dry-run stdout: %q", stdout)
	}

	if _, _, err := runTool(t, "-mode=versioncheck", "-root", repo, "-tag", "v0.6.10022026120700"); err != nil {
		t.Fatalf("valid same-minor tag err = %v", err)
	}
	if _, _, err := runTool(t, "-mode=versioncheck", "-root", repo, "-tag", "v0.6.10002026120700"); !errors.Is(err, errVersionCounterRule) {
		t.Fatalf("reset counter on same minor err = %v, want %v", err, errVersionCounterRule)
	}
	if _, _, err := runTool(t, "-mode=versioncheck", "-root", repo, "-tag", "v0.7.10002026120700"); err != nil {
		t.Fatalf("valid next-minor tag err = %v", err)
	}
	if _, _, err := runTool(t, "-mode=doccheck", "-root", repo, "-tag", "v0.7.10002026120700"); err == nil || !strings.Contains(err.Error(), "-tag applies to -mode=versioncheck only") {
		t.Fatalf("-tag with doccheck err = %v, want mode mismatch error", err)
	}

	// Exhaust counter 1000..1999 in a small test repo and verify dry-run still passes.
	exhaustRepo := newGitRepo(t, map[string]string{
		"tools/upstream/sync_manifest.json": `{"release_tag": "release-20261207.0"}` + "\n",
	})
	headSHA := gitCommitAll(t, exhaustRepo, "initial")
	var refs strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&refs, "create refs/tags/v0.6.1%03d2026113000 %s\n", i, headSHA)
	}
	cmd := exec.Command("git", "update-ref", "--stdin")
	cmd.Dir = exhaustRepo
	cmd.Stdin = strings.NewReader(refs.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git update-ref --stdin: %v\n%s", err, out)
	}
	stdout, _, err = runTool(t, "-mode=versioncheck", "-root", exhaustRepo)
	if err != nil {
		t.Fatalf("dry-run at counter 1999 err = %v", err)
	}
	if !strings.Contains(stdout, "next_same_minor=exhausted") || !strings.Contains(stdout, "next_minor=v0.7.10002026120700") {
		t.Fatalf("unexpected exhausted dry-run stdout: %q", stdout)
	}
}
