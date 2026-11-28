# HAR Triage v0.1.3

- Fix installation on Harness `0.2.2-rc.5`. Its plugin manager rejects the v0.1.2 bundle because the SDK peer ranges omit this host. Add the exact SDK version and its Cordis `4.1.x` dependency; retain previously accepted hosts.
- Run packed-profile acceptance on `0.2.1-rc.4`, `0.2.2-alpha.2` and `0.2.2-rc.5`. The rc.5 check uses the host's batch tool-execution API and checks synthetic-secret omission, source preservation, overwrite refusal and workspace boundaries without a model call.
- Allow `smoke:profile` to accept an existing tarball as its second argument, so published bundles can be verified directly.

# HAR Triage v0.1.2

- Accept Harness `0.2.1-rc.4` and `0.2.2-alpha.2` explicitly, including the alpha host's Cordis `4.0.6-alpha.1`. Keep the existing peer versions. The previous bundle was rejected by both new hosts during an actual `dsh plugin add`.
- Verify packaged installation and tool dispatch in fresh profiles on both new hosts. Synthetic secrets remain absent from output, source bytes stay unchanged, and overwrite/workspace-escape attempts are refused. No plugin behavior changed.
- Adapt profile acceptance to alpha.2's batch tool-execution API, verify the installed plugin version, and cover rc.2, rc.3, rc.4 and alpha.2 in CI and release acceptance. No model call or real traffic is used.
