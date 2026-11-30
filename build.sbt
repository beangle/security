import org.beangle.parent.Dependencies.*
import org.beangle.parent.Settings.*

ThisBuild / organization := "org.beangle.security"
ThisBuild / version := "4.5.6-SNAPSHOT"

ThisBuild / scmInfo := Some(
  ScmInfo(
    uri("https://github.com/beangle/security"),
    "scm:git@github.com:beangle/security.git"
  )
)

ThisBuild / developers := List(
  Developer(
    id = "chaostone",
    name = "Tihua Duan",
    email = "duantihua@gmail.com",
    url = uri("http://github.com/duantihua")
  )
)

val beangle_commons = "org.beangle.commons" % "beangle-commons" % "6.3.9-SNAPSHOT"
val beangle_jdbc = "org.beangle.jdbc" % "beangle-jdbc" % "1.1.21"
val beangle_cache = "org.beangle.cache" % "beangle-cache" % "0.1.24"
val beangle_web = "org.beangle.web" % "beangle-web" % "0.7.12"
val beangle_serializer = "org.beangle.serializer" % "beangle-serializer" % "0.1.30"
val beangle_notify = "org.beangle.notify" % "beangle-notify" % "0.1.28"

lazy val root = (project in file("."))
  .settings(
    name := "beangle-security-root",
    common,
    publish / skip := true
  )
  .aggregate(core, ids)

lazy val core = (project in file("core"))
  .settings(
    name := "beangle-security",
    common,
    description := "The Beangle Security Library",
    homepage := Some(uri("https://beangle.github.io/security/index.html")),
    Compile / mainClass := Some("org.beangle.security.realm.ldap.Main"),
    libraryDependencies ++= Seq(beangle_commons, beangle_cache, beangle_jdbc, beangle_web, slf4j, protobuf),
    libraryDependencies ++= Seq(logback_classic % "test", beangle_serializer % "test", scalatest, mockito)
  )

lazy val ids = (project in file("ids"))
  .settings(
    name := "beangle-ids",
    common,
    description := "The Beangle IDS Library",
    homepage := Some(uri("https://beangle.github.io/ids/index.html")),
    libraryDependencies ++= Seq(logback_classic % "test", scalatest, beangle_commons, beangle_jdbc, beangle_cache),
    libraryDependencies ++= Seq(beangle_notify, jedis, caffeine)
  )
  .dependsOn(core)
