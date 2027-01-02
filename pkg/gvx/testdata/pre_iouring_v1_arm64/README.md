# Checkpoint Bundle From Before `io_uring`

`TestRestoreRejectsBundleBeforeIOUring` restores this bundle. The release `v0.40.10002026120704` (commit `59ddf1189493aaf49028cd673cf16521eed30330`) saved it on `darwin/arm64`. That release is the last commit without `pkg/sentry/iouring`. The guest is the `/bin/cat` layer of `buildTestCatLayer`, without a network.

Run these commands in the root of the repository to create the bundle again:

```bash
git worktree add --detach ../gvx-v0.40 v0.40.10002026120704
cp pkg/gvx/testdata/pre_iouring_v1_arm64/generate_test.go.txt ../gvx-v0.40/pkg/gvx/generate_test.go
cd ../gvx-v0.40
BUNDLE_DIR=/tmp/bundle go test -exec "$PWD/scripts/codesign-exec.sh" ./pkg/gvx -run 'TestGenerateBundle$'
```

`BUNDLE_DIR` must name a directory that does not exist. Copy its four files here, and set their mode to 0644.
