<!-- source: 34962561bce2 -->
# Performance benchmarks of the accesses (NF-01, NF-02)

This page describes how the latency added by Ostena (NF-01) and the time to establish a session (NF-02) are measured, gives the figures recorded and says what is not covered. A criterion is written "met" only if it is measured.

```bash
cargo xtask bench native   # SSH, RDP, VNC and tunnel, on the loopback (about 3 min)
cargo xtask bench portal   # SSH terminal and VNC desktop of the portal in Chromium (about 12 min)
cargo xtask bench load     # the same, and the native SSH client, with 1, 32 and 64 sessions (12 to 35 min)
cargo xtask bench endurance 3600   # all-in-one node: mixed sessions for hours (section 8)
tests/bench/capacity.sh 5000 28800 # one gateway: thousands of native SSH sessions (section 8)
cargo xtask bench rdp      # RDP desktop of the portal through the Windows agent: in the laboratory only (lab/bench-rdp.sh)
```

`bench portal` and `bench load` require the environment of `tests/portal/e2e.sh` (PostgreSQL 16, sshd, Node, `npm ci` and Chromium in `portal/e2e/`) and an optimised binary that embeds the portal (`cargo xtask portal`, then `cargo build --release -p ostena-cli`, then `OSTENA_BIN=target/release/ostena` as an absolute path). The table and the raw samples go into `target/bench/`.

## 1. Thresholds

| Access | Added latency at p99 | Establishment at p95 |
|---|---|---|
| Native SSH | ≤ 3 ms | < 5 s |
| RDP passthrough | ≤ 5 ms | < 5 s |
| VNC ([ADR-0029](adr/0029-acces-vnc.md)) | ≤ 8 ms | < 5 s |
| Browser | ≤ 10 ms | < 5 s |

A threshold exceeded **or not measured** (benchmark missing, too few samples) makes the task fail. The tunnel alone (≤ 1 ms) is displayed, without blocking. The thresholds are in `CRITERIA` (`xtask/src/bench.rs`).

## 2. Method

- **Added latency, not absolute latency.** Each sample through Ostena has its direct sample (same client, same test target, without Ostena), taken just before or just after, in the same process; the order is reversed at each pair. A slowness of the machine affects both paths.
- **Sample.** 7 repetitions of 2,000 pairs per measurement (500 pairs in the browser), after a warm-up that is discarded: the p99 of a repetition has 20 values above it (5 in the browser).
- **Value kept.** For each repetition, p99 through Ostena minus direct p99; then the median of the 7. It is this value that is compared with the threshold. The machine has to be disturbed during 4 repetitions out of 7 to distort it: this is how the noise of a shared runner is handled, without raising a threshold.
- **Uncertainty.** The extremes of the 7 repetitions, in square brackets in the tables, bracket the true median with a probability of 98% (1 − 2⁻⁶), if the repetitions are independent. A long disturbance, which affects them all, is not visible there. The difference of two p99 is not the p99 of the differences: it says by how much the p99 seen by the user moves.
- **Desktop in the browser.** The direct reference is the same as for the terminal: a keystroke in the same page, and a local WebSocket echo of the same size. The path through Ostena stops when the image of the answer is **drawn** in the page (`canvas`). The difference therefore contains everything that the reference does not have: core, tunnel, agent (recording included), answer of the test target, then reception, **decoding and drawing** by the page. There is no equivalent direct client: no browser speaks VNC or RDP. A second value, "message received", stops before the decoding; it locates a difference and is not judged. The display by the screen (up to one refresh period) is in neither of the two.
- **Load.** A generator without a browser (`tests/bench/load.mjs`) keeps the other sessions open and types in them every 200 ms, once the previous answer has been received; one keystroke in 25 asks for much more (2,000 bytes pasted, a quarter of a VNC screen, a whole row in RDP). The sessions are in equal parts VNC desktops, terminals of the portal and native OpenSSH clients, spread over several users and resources; all of them go through **a single agent**. One more session is measured as above. The generator gives its own delay (event loop) and the resources are recorded per process: this is what tells its saturation, or that of the machine, from that of Ostena.
- **Steps.** By default, an agent accepts 64 sessions (`max_sessions`), 8 per user and 8 per resource. The thresholds judge **1 and 32 sessions**, half of this limit: a single 4-core machine here carries the bastion, PostgreSQL, the targets, the generator and the browser, and each one types far more often than an administrator does. **64 sessions**, the limit, are measured and displayed without being judged. For RDP, through the Windows agent with 2 virtual processors: 1 and 16 judged, 32 displayed.
- **OpenSSH.** Since its version 9.5, the OpenSSH client holds back keystrokes to a multiple of 20 ms (`ObscureKeystrokeTiming`). The option is turned off in both clients of the benchmark, direct and through Ostena: it would hide what is being measured. It remains active for the user, with or without a bastion.
- **Establishment.** Absolute time through Ostena, p95 of 200 connections (5 × 40), from the TCP connection to the first useful result; 40 openings in the browser, from the click to the first output of the terminal.
- **Browser.** The direct reference is a real keystroke in the same page, whose handler sends as many bytes to a local WebSocket echo: what the browser takes is in both paths. Chromium also holds back some messages received after a keystroke until its next frame, up to 16 ms, in both paths. Since 2026-12-23, the benchmark starts it without this wait (`--disable-features=DeferRendererTasksAfterInput`): larger than what is being measured, it hid the defects of the page itself (section 7) and made the p99 of the desktop unstable. The user keeps it, with or without a bastion. The figures of the terminal recorded before this date contain it.

| Benchmark | Path measured | Target |
|---|---|---|
| `ostena-ssh`, `relay` | client → agent (transcript included) → target | test SSH server, echo |
| `ostena-rdp`, `native` | client → agent (TLS, recording included) → target; keystroke → H.264 frame | test RDP server |
| `ostena-rfb`, `relay` | client → agent (TLS, recording included) → target; keystroke → rectangle, 1280 × 720 screen | test VNC server |
| `ostena-tunnel`, `latency` | agent ↔ core, QUIC and TCP fallback | echo |
| `portal/e2e/bench`, terminal | Chromium → core (TLS, WebSocket) → tunnel → agent → sshd → process of the target, and back | OpenSSH |
| `portal/e2e/bench`, VNC desktop | Chromium → core → tunnel → Debian agent (recording included) → target, and back to the drawing, 1280 × 720 screen | test VNC server |
| `portal/e2e/bench`, RDP desktop | Chrome → core → tunnel → **Windows Server 2022 agent** → target, and back to the drawing (H.264), 1280 × 720 screen | test RDP server |

## 3. Results

### Browser and load, GitHub runners, 2026-12-23

Times in milliseconds; shared virtual machines with 4 cores. Terminal, VNC and native SSH: [run 51337258128](https://github.com/Phdhebde/Ostena/actions/runs/51337258128), Xeon 6973P-C, agent on Linux. RDP: [run 51339201336](https://github.com/Phdhebde/Ostena/actions/runs/51339201336), EPYC 7763, laboratory, agent on Windows Server 2022 (2 virtual processors); each keystroke crosses the virtual network there twice in each direction, which is counted in the added latency.

| One session, end to end | Direct p50 / p99 | Through Ostena p50 / p99 | **Added at p99** [extremes] | Threshold | State |
|---|---|---|---|---|---|
| SSH terminal, keystroke → echo | 0.225 / 0.970 | 0.550 / 1.610 | **0.530** [0.230; 0.945] | 10 | met |
| VNC desktop, keystroke → image drawn | 0.215 / 0.410 | 0.535 / 0.960 | **0.475** [0.305; 1.100] | 8 | met |
| VNC desktop, keystroke → message received | 0.215 / 0.410 | 0.490 / 0.730 | 0.430 [0.270; 0.525] | 8 | indicative |
| RDP desktop, Windows agent, keystroke → image drawn | 0.790 / 3.965 | 5.705 / 10.210 | **6.220** [5.090; 6.675] | 10 | met |
| RDP desktop, Windows agent, keystroke → message received | 0.790 / 3.965 | 4.070 / 8.200 | 4.210 [3.240; 4.895] | 10 | indicative |

| Establishment, decision of the core included (40 openings) | p50 / **p95** / max | Threshold | State |
|---|---|---|---|
| SSH terminal, click → first output | 113 / **121** / 215 | 5,000 | met |
| VNC desktop, click → first image drawn | 61 / **66** / 78 | 5,000 | met |
| RDP desktop, Windows agent, click → first image drawn | 91 / **136** / 286 | 5,000 | met |

| Added at p99 under load [extremes] | 1 session | 32 sessions | 64 sessions (indicative) | Threshold | State |
|---|---|---|---|---|---|
| Native SSH (OpenSSH client) | **0.089** [0.081; 0.099] | **0.112** [0.083; 1.173] | 0.113 [0.088; 0.651] | 3 | met |
| SSH terminal of the portal | **0.650** [0.390; 1.150] | **1.575** [0.970; 2.455] | 1.930 [1.745; 2.720] | 10 | met |
| VNC desktop of the portal, drawn | **0.940** [0.565; 1.150] | **1.130** [0.530; 2.305] | 1.805 [0.955; 2.435] | 8 | met |

| Added at p99 under load [extremes] | 1 session | 16 sessions | 32 sessions (indicative) | Threshold | State |
|---|---|---|---|---|---|
| RDP desktop of the portal, Windows agent, drawn | **6.220** [5.090; 6.675] | **6.720** [6.540; 8.480] | 6.070 [5.175; 8.330] | 10 | met |

| Resources during the measurement | Core: cores / memory | Agent: cores / memory | Generator: cores | Machine: cores out of 4 |
|---|---|---|---|---|
| 1 session | 0.01 / 23 MiB | 0.01 / 32 MiB | — | 0.87 |
| 32 sessions (VNC, terminal, native SSH) | 0.05 / 34 MiB | 0.06 / 209 MiB | 0.04 | 1.32 |
| 64 sessions (VNC, terminal, native SSH) | 0.08 / 47 MiB | 0.10 / 375 MiB | 0.05 | 1.37 |
| 1 RDP desktop, Windows agent | 0.02 / 19 MiB | 0.08 / 14 MiB | — | 3.24 |
| 16 RDP desktops, Windows agent | 0.06 / 23 MiB | 0.16 / 57 MiB | 0.04 | 2.62 |
| 32 RDP desktops, Windows agent | 0.10 / 27 MiB | 0.24 / 102 MiB | 0.06 | 1.81 |

- **Nothing is saturated**: neither Ostena, nor the generator (its own delay is 1.7 to 2.1 ms at p99, all the keystrokes had their answer), nor the machine. The point where Ostena saturates is therefore not known. The browser and, in the laboratory, the four virtual machines take most of the processor.
- **The RDP desktop is the closest to its threshold.** About two thirds of the added latency are there before the page receives the message: the agent in a virtual machine that is itself virtualised. The share of the agent alone stays under 0.1 ms (tables below). The rest is the H.264 decoding without a graphics processor and the drawing.
- **`native` benchmarks of the same run**, added at p99 on Linux and Windows: SSH 0.061 and 0.045; RDP 0.588 and 0.286 for 31 KB; VNC 0.058 and 0.035.

### Development machine, 2026-12-22

Recorded before the corrections of section 7 and with the wait of Chromium (section 2), for the lines of the browser. Shared virtual machine, Intel Xeon at 2.10 GHz, 4 cores, Linux; optimised binaries; times in milliseconds.

| Added latency | Direct p50 / p99 | Through Ostena p50 / p99 | **Added at p99** [extremes] | Threshold | State |
|---|---|---|---|---|---|
| Native SSH, 64-byte round trip | 0.067 / 0.162 | 0.120 / 0.269 | **0.090** [0.061; 0.142] | 3 | met |
| RDP passthrough, keystroke → one-character frame | 0.100 / 0.309 | 0.149 / 0.410 | **0.101** [0.018; 0.175] | 5 | met |
| RDP passthrough, keystroke → 31 KB frame | 0.568 / 0.824 | 1.000 / 1.397 | **0.568** [0.522; 0.609] | 5 | met |
| Native VNC, keystroke → rectangle | 0.037 / 0.084 | 0.054 / 0.140 | **0.055** [0.028; 0.073] | 8 | met |
| Browser, SSH terminal end to end in the page | 10.110 / 12.940 | 11.750 / 14.445 | **1.510** [1.385; 1.690] | 10 | met |
| Browser, RDP desktop: **share of the agent alone** | 0.080 / 0.272 | 0.093 / 0.290 | **−0.001** [−0.062; 0.047] | 10 | met for this share |
| Browser, VNC desktop: **share of the agent alone** | 0.043 / 0.089 | 0.058 / 0.132 | **0.044** [0.033; 0.048] | 8 | met for this share |
| QUIC tunnel, 64 bytes | 0.029 / 0.062 | 0.066 / 0.128 | **0.057** [0.047; 0.080] | 1 | indicative |
| TCP tunnel, 64 bytes | 0.029 / 0.057 | 0.066 / 0.119 | **0.060** [0.047; 0.093] | 1 | indicative |

| Establishment | Direct p50 / p95 | Through Ostena p50 / **p95** / max | Threshold | State |
|---|---|---|---|---|
| Native SSH, without the decision of the core | 2.4 / 3.0 | 4.9 / **6.0** / 6.9 | 5,000 | met |
| RDP passthrough, without the decision of the core | 3.8 / 5.0 | 5.9 / **7.3** / 7.9 | 5,000 | met |
| Native VNC, without the decision of the core | 9.3 / 12.6 | 24.1 / **37.7** / 46.8 | 5,000 | met |
| Browser, SSH terminal, decision of the core included | — | 130 / **142** / 192 | 5,000 | met |

Check of the threshold: with an artificial delay of 3 ms per packet in the SSH relay, the benchmark measures 4.372 ms [4.335; 4.552] and fails.

### GitHub runners, 2026-12-22

[Run 51084192879](https://github.com/Phdhebde/Ostena/actions/runs/51084192879), shared virtual machines with 4 cores; times in milliseconds. Added at p99, median [extremes].

| Added latency | Linux (Xeon 6975P-C) | Windows Server 2022 (EPYC) | Threshold | State |
|---|---|---|---|---|
| Native SSH | **0.029** [0.026; 0.030] | **0.029** [0.026; 0.037] | 3 | met |
| RDP passthrough, one character | **0.039** [0.031; 0.045] | **0.047** [0.036; 0.179] | 5 | met |
| RDP passthrough, 31 KB | **0.186** [0.175; 0.227] | **0.195** [0.181; 0.497] | 5 | met |
| Native VNC | **0.018** [0.012; 0.021] | **0.023** [0.017; 0.033] | 8 | met |
| Browser, RDP desktop: **share of the agent alone** | **0.011** [0.007; 0.014] | **0.017** [−0.035; 0.023] | 10 | met for this share |
| Browser, VNC desktop: **share of the agent alone** | **0.011** [0.005; 0.019] | **0.009** [0.005; 0.054] | 8 | met for this share |
| Browser, SSH terminal end to end | **1.570** [1.380; 2.240] (EPYC 7763) | not measured | 10 | met on Linux |
| QUIC / TCP tunnel | **0.024** / **0.019** | **0.021** / **0.032** | 1 | indicative |

| Establishment at p95 | Linux | Windows Server 2022 | Threshold | State |
|---|---|---|---|---|
| Native SSH, without the decision of the core | 2.8 | 3.7 | 5,000 | met |
| RDP passthrough, without the decision of the core | 3.2 | 3.0 | 5,000 | met |
| Native VNC, without the decision of the core | 23.0 | 25.1 | 5,000 | met |
| Browser, SSH terminal, decision of the core included | 153 | not measured | 5,000 | met on Linux |

The production RDP agent runs on Windows: it is the Windows column that counts for it.

Another run, on other processor models ([51096714872](https://github.com/Phdhebde/Ostena/actions/runs/51096714872)), gives the same order of magnitude: at most 0.073 ms for SSH, 0.426 ms for RDP, 0.050 ms for VNC and 1.290 ms in the browser. The largest extreme of a repetition there is 0.611 ms outside the browser and 1.850 ms in the browser, far from the thresholds.

## 4. What is not covered

- **Real Windows target and Windows RDP client.** The passthrough is measured with a test client and a test target. The establishment against Windows is recorded separately (job `rdp-windows`, M2 demonstration): 1.3 s to the first image, but up to 10.5 s on Windows Server 2022 when a session left disconnected must first be closed ([demo-m2](demo-m2.md), section 5).
- **Real Windows desktop in the browser.** The RDP desktop is measured end to end with the real Windows agent, but against a test target: a Windows desktop takes from a few milliseconds to several seconds to draw a keystroke (section 6), and it is this that would be measured.
- **Decision of the core in the native establishment.** It is included only in the measurement of the portal.
- **Real network.** Everything goes through the loopback, or through the virtual network of a single machine for the RDP desktop: no loss, no jitter, no limited bandwidth.
- **Load.** Section 8 gives what is held in native SSH sessions. Still without a measurement: several agents on one core, 500 RDP sessions on one gateway, a continuous video stream, file transfers during the measurement.
- **Firefox.** The browser benchmark runs in Chromium only.
- **Memory of the agent for a 1920 × 1080 VNC screen** (ADR-0029): not measured yet.

## 5. Running them

- **Every night**: `.github/workflows/bench.yml`, at 05:43 UTC, after the end of `fuzz-nightly` (01:17, four hours at most), on 4 machines at most: Linux and Windows Server 2022 for `native`, Linux for `portal` and `load`, one after the other, and the laboratory (`lab.yml`) for `rdp`. The tables are in the summary and in an annotation of the run, the raw samples in the artefacts (90 days).
- **Before the merge into `main`**: GitHub starts a scheduled workflow only from `main`. The job `bench` of `ci.yml` therefore calls the same file on the PRs that modify a benchmark (with the browser) and at each pass of `dev` (without the browser). The `rdp` benchmark runs only at night or on demand.
- The 10% regression rule (CLAUDE.md) remains to be connected: it compares absolute values from one day to the next and requires a stable reference machine ([ADR-0005](adr/0005-perimetre-et-anti-ssrf.md)).

## 6. The keystroke → image "p99" of 3.9 s in the M2 demonstration

The M2 demonstration recorded, over 50 keystrokes in an RDP desktop of the portal, a p50 of 3.7 ms and an isolated value of 3,857.8 ms ([run 46925407163](https://github.com/Phdhebde/Ostena/actions/runs/46925407163)); run 46890541817 had given 5.2 and 4,006.5 ms.

**The wait is in the target, not in Ostena.** To find out, the agent now measures the time that the target takes to draw after an input (`target_answer_max_ms` and `target_answers_slow` in `rdp.session_ended`), and the demonstration keeps the keystrokes in order. It was played again in the laboratory on 2026-12-22 ([run 51103595514](https://github.com/Phdhebde/Ostena/actions/runs/51103595514)):

| | Seen in the page | Seen by the agent |
|---|---|---|
| Keystrokes of more than one second, when the session opens | 3 out of 50 (nos. 1, 9 and 10): 3,433.7, 3,068.2 and 1,601.3 ms | 3 waits for the target of more than one second, the longest of 3,431 ms |
| Relay of the agent, during the whole session | — | p99 0.99 ms, maximum 3.3 ms |
| 50 more keystrokes, in the same session, 20 s later | p50 3.2 ms, maximum 7.1 ms, none slow | no other wait |

- **Established**: the slow keystrokes are those that the target took more than one second to draw, and they exist only in the first seconds of the session. No defect was found in Ostena, so nothing was corrected.
- **Hypothesis**: the console of Windows Server 2022 (Core edition, 2 virtual processors) loads PowerShell when the session opens and does not handle the keyboard during this time. The SConfig tool, started at the same moment, does not seem to be the cause: with its automatic start turned off, keystrokes 1, 9 and 10 remain slow ([run 51096689061](https://github.com/Phdhebde/Ostena/actions/runs/51096689061)); the effect of this setting on the session was not checked separately. The Windows process responsible has not been identified.
- **Cannot be verified**: the runs of M2 had neither the measurement of the agent nor the order of the keystrokes. The same symptom there very probably has the same cause.

With 50 samples, a "p99" is their maximum. This measurement of the demonstration remains a complete round trip, target included, and does not judge the target of 10 ms **added**.

## 7. Defects found by these benchmarks in the desktops of the browser

Three delays were in the page of the portal, not in the agent or the core. They did not appear in the share of the agent alone.

| Defect | Measured effect | Correction |
|---|---|---|
| VNC: each image waited for the next frame of the browser, and the whole screen was copied again | added at p99 of 14.9 ms (p50 through Ostena 10.8 ms), development machine | the first one is drawn at once, and only what changes (`portal/src/vnc/painter.ts`) |
| VNC: a small update (the agent asks the target for one pixel again after each recorded image) took the place of the immediate drawing, and the next keystroke waited | 2.5% of the keystrokes delayed by 9 to 15 ms; added at p99 of 11.6 ms, then 1.9 ms once corrected, development machine | immediate drawing as long as few pixels have been drawn since the previous frame |
| RDP: each H.264 image was drawn then read back in full | added at p99 of 10.6 ms, threshold exceeded, then 6.2 ms ([run 51330420484](https://github.com/Phdhebde/Ostena/actions/runs/51330420484)); decoding and drawing alone: 4.3 ms at p50, then 1.4 ms | only the part that the target declares changed is converted and drawn (`portal/src/rdp/viewer.ts`), identical pixels |

Tests: `portal/tests/painter.test.mjs`, `portal/tests/viewer.test.mjs`, and `the_portal_draws_only_what_changed` (`ostena-web-client`).

## 8. Capacity and endurance (NF-05)

The requirement: 500 RDP sessions and 5,000 SSH sessions on a gateway with 16 vCPUs, 50 sessions on an all-in-one with 2 vCPUs and 3 GiB, held for 8 h.

**Gateway, native SSH sessions** (`tests/bench/capacity.sh`). The real core, the real agent and PostgreSQL run on the same machine as the clients and the target, which sends back what it receives. Each session has its grant and its encrypted recording, and one keystroke every 5 s. A session lost or refused makes the benchmark fail. Recorded on 2026-12-25, development machine (4 Xeon vCPUs at 2.3 GHz, 15 GiB):

| Sessions held | Time | Lost | Keystroke through Ostena, p50 / p99 / p99.9 | Direct, p50 / p99 | Memory of the core | Memory of the agent |
|---|---|---|---|---|---|---|
| 1,000 | 45 s | 0 | 0.35 / 0.90 / 2.82 ms | 0.15 / 0.74 ms | 75 MiB | 178 MiB |
| 5,000 | 2 min | 0 | 0.23 / 0.48 / 1.28 ms | 0.09 / 0.22 ms | 273 MiB | 897 MiB |

Recorded the same day on a GitHub runner with 4 vCPUs, 5 hours ([run 51783084020](https://github.com/Phdhebde/Ostena/actions/runs/51783084020)):

| Sessions held | Time | Lost | Keystrokes | Keystroke through Ostena, p50 / p99 / p99.9 | Direct, p50 / p99 | Memory of the core | Memory of the agent |
|---|---|---|---|---|---|---|---|
| 5,000 | 5 h | 0 | 17,999,997 | 0.24 / 0.48 / 1.66 ms | 0.10 / 0.22 ms | 268 MiB | 901 MiB |

- **Processor**, 5,000 sessions and 1,000 keystrokes per second: about 0.2 core for the agent and 0.1 for the core.
- **Memory**: about 180 KiB per session in the agent, 50 KiB in the core.
- **Opening**: 8 sessions per second, the rate of grants that the core admits for one agent. 5,000 openings therefore take a little more than 10 minutes. The simultaneous end of the 5,000 sessions is reported in 6 s.

**All-in-one** (`cargo xtask bench endurance`). A cgroup limits the core, the agent and PostgreSQL to 2 processors and 3 GiB together. The sessions are mixed: terminals and VNC desktops of the portal, native SSH. The latency and the memory are recorded by windows of 10 minutes, to see a drift.

Recorded on 2026-12-25 on a GitHub runner, 50 sessions for 5 hours ([run 51783084020](https://github.com/Phdhebde/Ostena/actions/runs/51783084020)). No session lost, no late answer:

| Sessions | Number | Keystrokes | p50 / p99 |
|---|---|---|---|
| Terminal of the portal | 17 | 1,530,138 | 0.56 / 3.29 ms |
| VNC desktop of the portal | 17 | 1,530,139 | 0.41 / 12.07 ms |
| Native SSH | 16 | 1,440,130 | 0.46 / 2.18 ms |

- **Memory, from start to end**: core from 51,012 to 51,240 KiB, agent from 311,164 to 311,364 KiB. No drift.
- **Processor**: 0.08 core for the core, 0.10 for the agent.
- **Reading**: these latencies include the target and the generator, whose own delay is 1.72 ms at p99. One keystroke in 25 asks for a quarter of a VNC screen, a much heavier image: the p99 of the desktop probably falls among them. The 12.07 ms exceed the 10 ms set for the share of the bastion; this benchmark, without a direct measurement, does not say what share comes from it.

**On demand in CI**: `bench.yml` started with `endurance-minutes` plays both, 330 minutes at most, because a GitHub runner stops a job after 6 h.

| Requirement | State |
|---|---|
| 5,000 SSH sessions on a gateway | held for 5 h on 4 vCPUs, none lost; **8 h: not measured** |
| 500 RDP sessions on a gateway | **not measured**: requires a Windows agent and a machine with 16 vCPUs |
| 50 sessions on an all-in-one, 8 h | held for 5 h, none lost; **8 h: not measured** |

**Defects found by this benchmark, corrected with it**:

- the core kept one thread per recorded session. Beyond 512 sessions, all agents together, the following ones were cut and the sign-ins waited;
- the configuration of an agent stopped at 1,024 sessions, and its service kept the open file limit of the system: about 500 SSH sessions;
- when many sessions ended together, some of the end reports were not written to the disk of the agent, and would have been lost if it had stopped before sending them.
