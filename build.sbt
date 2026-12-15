import java.lang.management.ManagementFactory
import scala.jdk.CollectionConverters._
import sbt.complete.DefaultParsers.spaceDelimited

ThisBuild / scalaVersion := "2.13.16"
ThisBuild / organization := "ergo.quantum"
ThisBuild / version      := "0.1.0-SNAPSHOT"

val forwardedBenchJvmFlags: Seq[String] = {
  val exactAllowed = Set(
    "-XX:+UnlockDiagnosticVMOptions",
    "-XX:+UseSHA",
    "-XX:-UseSHA",
    "-XX:+UseSHA256Intrinsics",
    "-XX:-UseSHA256Intrinsics",
    "-XX:+UseSHA512Intrinsics",
    "-XX:-UseSHA512Intrinsics"
  )
  val backendPrefix = "-Dsigma.crypto.slhDsaSha256Backend="
  // Preserve argument order and repetitions so repeated conflicting flags keep JVM last-wins semantics.
  ManagementFactory.getRuntimeMXBean.getInputArguments.asScala.toSeq
    .filter(arg => exactAllowed.contains(arg) || arg.startsWith(backendPrefix))
}

val benchSlhDsa = inputKey[Unit](
  "Run bench-slhdsa-node in a clean forked JVM without forking keygen or other CLI subcommands"
)

lazy val root = (project in file("."))
  .settings(
    name := "ergo-zero-fork-quantum-vaults",
    libraryDependencies ++= Seq(
      "org.scorexfoundation" %% "sigma-state" % "6.0.3",
      "org.scalatest"        %% "scalatest"   % "3.2.20" % Test
    ),
    benchSlhDsa := {
      val extraArgs = spaceDelimited("<args>").parsed
      val cp = (Compile / fullClasspath).value.files.map(_.getAbsolutePath).mkString(java.io.File.pathSeparator)
      val runJvmOpts = Vector("-Dfile.encoding=UTF-8") ++ forwardedBenchJvmFlags
      val forkOpts = ForkOptions()
        .withWorkingDirectory(baseDirectory.value)
        .withOutputStrategy(StdoutOutput)
        .withRunJVMOptions(runJvmOpts)
      val cmdArgs = Seq("-cp", cp, "ergo.quantum.VaultDemoApp", "bench-slhdsa-node") ++ extraArgs
      val rc = Fork.java(forkOpts, cmdArgs)
      if (rc != 0) sys.error(s"benchSlhDsa exited with non-zero status: $rc")
    },
    Test / parallelExecution := false,
    Test / fork := false
  )
