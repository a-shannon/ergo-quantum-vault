ThisBuild / scalaVersion := "2.13.16"
ThisBuild / organization := "ergo.quantum"
ThisBuild / version      := "0.1.0-SNAPSHOT"

lazy val root = (project in file("."))
  .settings(
    name := "ergo-zero-fork-quantum-vaults",
    libraryDependencies ++= Seq(
      "org.scorexfoundation" %% "sigma-state" % "6.0.3",
      "org.scalatest"        %% "scalatest"   % "3.2.20" % Test
    ),
    Test / parallelExecution := false,
    Test / fork := false
  )
