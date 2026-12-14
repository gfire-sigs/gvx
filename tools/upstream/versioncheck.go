package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	errInvalidReleaseTag    = errors.New("invalid release tag format")
	errVersionCounterRule   = errors.New("release counter violates monotonic rule")
	errVersionSeriesRule    = errors.New("release minor/major series violates progression rule")
	errVersionUpstreamRule  = errors.New("release tag upstream date disagrees with sync_manifest.json or regresses")
	errVersionHistoryBroken = errors.New("existing release tag history violates versioning rules")
)

var (
	releaseTagRe         = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.1([0-9]{3})([0-9]{8})([0-9]{2})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
	legacyReleaseTagRe   = regexp.MustCompile(`^v0\.[0-5]\.(0|[1-9][0-9]*)$`)
	upstreamReleaseTagRe = regexp.MustCompile(`^release-([0-9]{8})\.(0|[1-9][0-9]?)$`)
)

// releaseVersion holds the parsed fields of a gvx SemVer release tag.
type releaseVersion struct {
	Raw            string
	Major          int
	Minor          int
	Counter        int
	UpstreamDate   string
	UpstreamSuffix string
	Prerelease     string
}

func (v releaseVersion) upstreamStamp() string {
	return v.UpstreamDate + v.UpstreamSuffix
}

func compareReleaseVersions(a, b releaseVersion) int {
	return cmp.Or(
		cmp.Compare(a.Major, b.Major),
		cmp.Compare(a.Minor, b.Minor),
		cmp.Compare(a.Counter, b.Counter),
		cmp.Compare(a.Raw, b.Raw),
	)
}

func parseReleaseTag(tag string) (releaseVersion, error) {
	m := releaseTagRe.FindStringSubmatch(tag)
	if m == nil {
		return releaseVersion{}, fmt.Errorf("%w: %q must match vMAJOR.MINOR.1CCCYYYYMMDDNN[-prerelease]", errInvalidReleaseTag, tag)
	}
	if m[6] != "" && !validSemVerPrerelease(m[6]) {
		return releaseVersion{}, fmt.Errorf("%w: %q has invalid SemVer pre-release %q", errInvalidReleaseTag, tag, m[6])
	}
	if _, err := time.Parse("20060102", m[4]); err != nil {
		return releaseVersion{}, fmt.Errorf("%w: %q has invalid upstream date %q", errInvalidReleaseTag, tag, m[4])
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return releaseVersion{}, fmt.Errorf("%w: parse major in %q: %v", errInvalidReleaseTag, tag, err)
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return releaseVersion{}, fmt.Errorf("%w: parse minor in %q: %v", errInvalidReleaseTag, tag, err)
	}
	counter, err := strconv.Atoi(m[3])
	if err != nil {
		return releaseVersion{}, fmt.Errorf("%w: parse counter in %q: %v", errInvalidReleaseTag, tag, err)
	}
	return releaseVersion{
		Raw:            tag,
		Major:          major,
		Minor:          minor,
		Counter:        counter,
		UpstreamDate:   m[4],
		UpstreamSuffix: m[5],
		Prerelease:     m[6],
	}, nil
}

func validSemVerPrerelease(pre string) bool {
	for part := range strings.SplitSeq(pre, ".") {
		if part == "" {
			return false
		}
		allDigits := true
		for i := range len(part) {
			if part[i] < '0' || part[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits && len(part) > 1 && part[0] == '0' {
			return false
		}
	}
	return true
}

func parseUpstreamReleaseTag(releaseTag string) (date, suffix string, err error) {
	m := upstreamReleaseTagRe.FindStringSubmatch(strings.TrimSpace(releaseTag))
	if m == nil {
		return "", "", fmt.Errorf("%w: manifest release_tag %q must match release-YYYYMMDD.N (0..99, no leading zeros)", errVersionUpstreamRule, releaseTag)
	}
	if _, err := time.Parse("20060102", m[1]); err != nil {
		return "", "", fmt.Errorf("%w: manifest release_tag %q has invalid date", errVersionUpstreamRule, releaseTag)
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return "", "", fmt.Errorf("%w: parse suffix in %q: %v", errVersionUpstreamRule, releaseTag, err)
	}
	return m[1], fmt.Sprintf("%02d", n), nil
}

func collectStableReleaseVersions(existingTags []string, excludeTag string) (stable []releaseVersion, excludedPresent bool, err error) {
	for _, raw := range existingTags {
		tag := strings.TrimSpace(raw)
		if tag == "" || !strings.HasPrefix(tag, "v") {
			continue
		}
		if excludeTag != "" && tag == excludeTag {
			excludedPresent = true
			continue
		}
		if legacyReleaseTagRe.MatchString(tag) {
			continue
		}
		v, err := parseReleaseTag(tag)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %w", errVersionHistoryBroken, err)
		}
		if v.Prerelease != "" {
			continue
		}
		stable = append(stable, v)
	}
	slices.SortFunc(stable, compareReleaseVersions)
	return stable, excludedPresent, nil
}

func checkReleaseStep(prev, next releaseVersion) error {
	if next.Major == prev.Major && next.Minor == prev.Minor {
		if prev.Counter >= 999 {
			return fmt.Errorf("%w: v%d.%d reached counter 1999 (%s); increment MINOR",
				errVersionCounterRule, next.Major, next.Minor, prev.Raw)
		}
		wantCounter := prev.Counter + 1
		if next.Counter != wantCounter {
			return fmt.Errorf("%w: %s has counter 1%03d after %s; without incrementing MINOR, the counter must increment unconditionally to 1%03d even when the upstream date changes",
				errVersionCounterRule, next.Raw, next.Counter, prev.Raw, wantCounter)
		}
		if next.upstreamStamp() < prev.upstreamStamp() {
			return fmt.Errorf("%w: %s upstream stamp %s precedes %s from %s",
				errVersionUpstreamRule, next.Raw, next.upstreamStamp(), prev.upstreamStamp(), prev.Raw)
		}
		return nil
	}
	sameMajorNext := next.Major == prev.Major && next.Minor == prev.Minor+1
	nextMajorZero := next.Major == prev.Major+1 && next.Minor == 0
	if !sameMajorNext && !nextMajorZero {
		return fmt.Errorf("%w: %s starts v%d.%d after v%d.%d (%s)",
			errVersionSeriesRule, next.Raw, next.Major, next.Minor, prev.Major, prev.Minor, prev.Raw)
	}
	if next.Counter != 0 {
		return fmt.Errorf("%w: first release %s of v%d.%d must reset counter to 1000, got 1%03d",
			errVersionCounterRule, next.Raw, next.Major, next.Minor, next.Counter)
	}
	if next.upstreamStamp() < prev.upstreamStamp() {
		return fmt.Errorf("%w: %s upstream stamp %s precedes %s from %s",
			errVersionUpstreamRule, next.Raw, next.upstreamStamp(), prev.upstreamStamp(), prev.Raw)
	}
	return nil
}

func validateStableSlice(stable []releaseVersion) (latest releaseVersion, hasLatest bool, err error) {
	if len(stable) == 0 {
		return releaseVersion{}, false, nil
	}
	prev := stable[0]
	if prev.Counter != 0 {
		return releaseVersion{}, false, fmt.Errorf("%w: %w: first tag %s must start at counter 1000", errVersionHistoryBroken, errVersionCounterRule, prev.Raw)
	}
	for _, cur := range stable[1:] {
		if err := checkReleaseStep(prev, cur); err != nil {
			return releaseVersion{}, false, fmt.Errorf("%w: %w", errVersionHistoryBroken, err)
		}
		prev = cur
	}
	return prev, true, nil
}

func validateReleaseHistory(existingTags []string) (latest releaseVersion, hasLatest bool, err error) {
	stable, _, err := collectStableReleaseVersions(existingTags, "")
	if err != nil {
		return releaseVersion{}, false, err
	}
	return validateStableSlice(stable)
}

// validateReleaseTag enforces AGENTS.md Section 5.2 against existing tags and
// tools/upstream/sync_manifest.json.
func validateReleaseTag(candidateTag string, existingTags []string, manifestReleaseTag string) (releaseVersion, error) {
	cand, err := parseReleaseTag(candidateTag)
	if err != nil {
		return releaseVersion{}, err
	}
	wantDate, wantSuffix, err := parseUpstreamReleaseTag(manifestReleaseTag)
	if err != nil {
		return releaseVersion{}, err
	}
	if cand.UpstreamDate != wantDate || cand.UpstreamSuffix != wantSuffix {
		return releaseVersion{}, fmt.Errorf("%w: tag %s encodes upstream %s%s, want %s%s from %s",
			errVersionUpstreamRule, candidateTag, cand.UpstreamDate, cand.UpstreamSuffix, wantDate, wantSuffix, manifestReleaseTag)
	}
	otherStable, alreadyTagged, err := collectStableReleaseVersions(existingTags, candidateTag)
	if err != nil {
		return releaseVersion{}, err
	}

	// Reject any duplicate (Major, Minor, Counter) regardless of upstream date.
	for _, v := range otherStable {
		if v.Major == cand.Major && v.Minor == cand.Minor && v.Counter == cand.Counter {
			return releaseVersion{}, fmt.Errorf("%w: %s reuses counter 1%03d already used by %s; increment the counter unconditionally when MINOR does not change",
				errVersionCounterRule, candidateTag, cand.Counter, v.Raw)
		}
	}

	// A stable tag already in existingTags (normal tag push, re-run, or
	// multi-tag push) is validated in its sorted position among all stable tags.
	if alreadyTagged && cand.Prerelease == "" {
		allStable := append(append([]releaseVersion(nil), otherStable...), cand)
		slices.SortFunc(allStable, compareReleaseVersions)
		idx := slices.IndexFunc(allStable, func(v releaseVersion) bool { return v.Raw == cand.Raw })
		if idx == 0 {
			if cand.Counter != 0 {
				return releaseVersion{}, fmt.Errorf("%w: first release %s of v%d.%d must use counter 1000, got 1%03d",
					errVersionCounterRule, candidateTag, cand.Major, cand.Minor, cand.Counter)
			}
		} else if err := checkReleaseStep(allStable[idx-1], cand); err != nil {
			return releaseVersion{}, err
		}
		if idx+1 < len(allStable) {
			if err := checkReleaseStep(cand, allStable[idx+1]); err != nil {
				return releaseVersion{}, err
			}
		}
		if _, _, err := validateStableSlice(allStable); err != nil {
			return releaseVersion{}, err
		}
		return cand, nil
	}

	// A new stable tag (not yet in existingTags) or any pre-release tag must
	// advance strictly from the latest existing stable release.
	latest, hasLatest, err := validateStableSlice(otherStable)
	if err != nil {
		return releaseVersion{}, err
	}
	if !hasLatest {
		if cand.Counter != 0 {
			return releaseVersion{}, fmt.Errorf("%w: first release %s of v%d.%d must use counter 1000, got 1%03d",
				errVersionCounterRule, candidateTag, cand.Major, cand.Minor, cand.Counter)
		}
		return cand, nil
	}
	if err := checkReleaseStep(latest, cand); err != nil {
		return releaseVersion{}, err
	}
	return cand, nil
}

func readManifestReleaseTag(rootDir string) (string, error) {
	p := filepath.Join(rootDir, "tools", "upstream", "sync_manifest.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("read sync_manifest.json: %w", err)
	}
	var m SyncManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("parse sync_manifest.json: %w", err)
	}
	if strings.TrimSpace(m.ReleaseTag) == "" {
		return "", fmt.Errorf("%w: sync_manifest.json has an empty release_tag", errVersionUpstreamRule)
	}
	return m.ReleaseTag, nil
}

func listGitVersionTags(ctx context.Context, rootDir string) ([]string, error) {
	out, err := git(ctx, rootDir, "tag", "-l", "v*")
	if err != nil {
		return nil, fmt.Errorf("list git version tags: %w", err)
	}
	var tags []string
	for line := range strings.SplitSeq(out, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}
	return tags, nil
}

func versionCheckMode(ctx context.Context, rootDir, candidateTag string, stdout io.Writer) error {
	manifestTag, err := readManifestReleaseTag(rootDir)
	if err != nil {
		return err
	}
	existingTags, err := listGitVersionTags(ctx, rootDir)
	if err != nil {
		return err
	}
	if candidateTag != "" {
		v, err := validateReleaseTag(candidateTag, existingTags, manifestTag)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "versioncheck passed: tag=%s counter=1%03d upstream=%s\n", v.Raw, v.Counter, manifestTag)
		return nil
	}
	latest, hasLatest, err := validateReleaseHistory(existingTags)
	if err != nil {
		return err
	}
	date, suffix, err := parseUpstreamReleaseTag(manifestTag)
	if err != nil {
		return err
	}
	if !hasLatest {
		fmt.Fprintf(stdout, "versioncheck passed: history=0 upstream=%s\n", manifestTag)
		return nil
	}
	nextMinor := fmt.Sprintf("v%d.%d.1000%s%s", latest.Major, latest.Minor+1, date, suffix)
	if _, err := validateReleaseTag(nextMinor, existingTags, manifestTag); err != nil {
		return fmt.Errorf("dry-run next minor check failed: %w", err)
	}
	nextSameMinor := "exhausted"
	if latest.Counter < 999 {
		nextSameMinor = fmt.Sprintf("v%d.%d.1%03d%s%s", latest.Major, latest.Minor, latest.Counter+1, date, suffix)
		if _, err := validateReleaseTag(nextSameMinor, existingTags, manifestTag); err != nil {
			return fmt.Errorf("dry-run next same-minor check failed: %w", err)
		}
	}
	fmt.Fprintf(stdout, "versioncheck passed: latest=%s next_same_minor=%s next_minor=%s\n", latest.Raw, nextSameMinor, nextMinor)
	return nil
}
