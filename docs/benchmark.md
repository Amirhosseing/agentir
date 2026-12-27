# Benchmark and evidence method

All evidence is synthetic and local. The included case is designed to exercise the engine; it is not a real incident or a measure of accuracy in production.

```sh
go test -count=1 ./...
go build -o bin/agentir ./cmd/agentir
./bin/agentir doctor
./bin/agentir collect cases/laptop-01
./bin/agentir verify cases/laptop-01
./bin/agentir analyze cases/laptop-01 --fail-on none
```

The v0.7.0 demo evidence contains 11 artifacts, 48 events, six sessions and 26 findings across all 14 built-in detections; the benign near-miss session has no findings and the evidence hashes verify. These are fixture assertions, not an external precision claim.

For repeatable timings, record commit, OS/arch, Go version, input bytes/artifact count, command and raw repetitions. Benchmark collection, verification, parsing and detection separately. Do not claim EVTX completeness, SIEM interoperability or response scalability without publishing the corresponding test corpus and results. See the README for the intentionally limited Sigma-lite/YARA-lite syntax and opt-in network behavior.
