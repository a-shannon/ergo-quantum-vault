# Replay seven synthetic Ergo transactions offline

Use the [review guide](../../formal/REVIEW.md) for the claim behind each check. This optional step runs outside CI. No node service, wallet, network connection or funds are needed once dependencies are available.

## Prerequisites

Run the [Scala and Lean commands](../../formal/README.md#reproduce-from-the-repository-root) first in a fresh checkout. Return to the repository root. Keep the resulting `target` and `formal/.lake` directories. The reference run used Windows, JDK 17.0.19, sbt 1.10.7, Scala 2.13.16, sigma-state 6.0.3, Python 3.12 and Lean 4.24.0. Put `java` and `lake` on PATH. The Python scripts use only the standard library.

- Obtain `ergo-6.0.8.jar` from the [Ergo 6.0.8 release](https://github.com/ergoplatform/ergo/releases/tag/v6.0.8) or `ergo-6.0.9.jar` from the [Ergo 6.0.9 release](https://github.com/ergoplatform/ergo/releases/tag/v6.0.9). The runner accepts only these two files, with SHA-256 `e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346` (`6.0.8`) or `bbc0ae76dcf0fee192cdf26daf437ba6c6f9eb1054fee657955c20beb2a4fbe6` (`6.0.9`). Both give the same expected output.
- Set `SCALA_CACHE` to the `org/scala-lang` directory in a Maven-layout cache. It must contain `scala-compiler`, `scala-library` and `scala-reflect` for **both** 2.13.16 and 2.12.20. For example, one path relative to it is `scala-compiler/2.12.20/scala-compiler-2.12.20.jar`. The second compiler is for the node JAR. [dependencies.txt](dependencies.txt) pins the ordered test classpath JARs followed by the six compiler inputs. A clean project build matters because these hashes do not cover the compiled class directories.
- Set `ERGO_JAR` to the JAR path and `REPLAY_WORK` to a new directory outside the checkout with an existing parent. Use short paths. The exporter checks exact source bytes before selecting fixture lines. A dependency, line-ending or source mismatch should be investigated before changing a pin.

## Run from the repository root

PowerShell, with the three environment variables set:

```powershell
python -B scripts/slh-replay/replay.py . "$env:ERGO_JAR" scripts/slh-replay/epoch-extension.txt "$env:SCALA_CACHE" "$env:REPLAY_WORK"
if ($LASTEXITCODE) { throw 'Replay failed' }
python -B scripts/slh-replay/verify.py . "$env:REPLAY_WORK"
if ($LASTEXITCODE) { throw 'Verification failed' }
```

[replay.py](replay.py) generates a temporary exporter from the [Scala fixtures](../../src/test/scala/ergo/quantum/StatelessSlhDsaVaultSpec.scala). It compares 20 `MATCH` records, seven `PASS` records and 34 file digests with [expected.txt](expected.txt). Each `PASS` records the case, input count, transaction size, program size, validation cost in this context and BLAKE2b-256 of the program. Lean should then report `Matched 20 rows` for `views.tsv`.

[verify.py](verify.py) checks the [17 Scala outputs](vectors.txt), wire files, ordered views and distinct box count. It requires two deliberately wrong expected verdicts to fail, one at row 1 and one at row 13. These are controls on the replay, not rejected transactions. Success ends with `Matched vectors, wire artifacts, ordered views and distinct box count.`

All seven transactions are positive examples without data inputs. The validation context uses versions 3/3, a synthetic preheader at height 2,000,000, the genesis state digest and parameters parsed at height 1,934,336. The extension digest checks the included fixture, not its inclusion in a live chain. Costs are specific to this context.
