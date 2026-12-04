import { existsSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { env, options } from "./context.mjs";

const usage = `usage: ./build.mjs setup [--context CONTEXT]
       ./build.mjs [build|trust|test|check|clean|assets] [--self-contained] [<goos>/<goarch>]
       ./build.mjs docker build [--context CONTEXT] [--registry REGISTRY] [--prune] [--full [DL [APT]]]
                                [<os>/<arch>[,...]]
       ./build.mjs docker push --registry REGISTRY [--context CONTEXT] [--full]
       ./build.mjs deb [--context CONTEXT]
       ./build.mjs dist [--all] [--dpkg] [--context CONTEXT]
       ./build.mjs install
       ./build.mjs apt [--context CONTEXT] [--key FILE] [--passphrase-file FILE] [SOURCE [DEST]]
       ./build.mjs sums [DIR [GLOB]]
       ./build.mjs publish [--all] [--key FILE] [--passphrase-file FILE] [--glob GLOB]
                           [--context CONTEXT] [--registry REGISTRY] [--push] [--prune]
                           [--full [DL [APT]]] [<os>/<arch>[,...]]`;

// Parses the command line into options, or prints the usage and exits.
export function parseArguments() {
  let parsed;
  try {
    parsed = parseArgs({
      options: {
        "self-contained": { type: "boolean", default: false },
        push: { type: "boolean", default: false },
        prune: { type: "boolean", default: false },
        dpkg: { type: "boolean", default: false },
        all: { type: "boolean", default: false },
        full: { type: "boolean" },
        registry: { type: "string" },
        context: { type: "string" },
        key: { type: "string" },
        "passphrase-file": { type: "string" },
        glob: { type: "string" },
      },
      allowPositionals: true,
      tokens: true,
    });
  } catch (error) {
    console.error(`build.mjs: ${error.message}\n\n${usage}`);
    process.exit(2);
  }
  const { values, tokens } = parsed;
  const selfContained = values["self-contained"];
  const { push, prune, dpkg } = values;
  const allPlatforms = values.all;
  let registry = values.registry ?? null;
  let keyFile = values.key ?? null;
  let passphraseFile = values["passphrase-file"] ?? null;
  const glob = values.glob ?? null;
  const context = values.context ?? null;

  // --full takes up to two directories right after it: the release archives and the repository.
  let fullDirs = null;
  const taken = new Set();
  for (const [i, token] of tokens.entries()) {
    if (token.kind !== "option" || token.name !== "full") {
      continue;
    }
    fullDirs = [];
    for (let j = i + 1; fullDirs.length < 2 && j < tokens.length; j++) {
      const next = tokens[j];
      if (next.kind !== "positional" || next.index !== tokens[j - 1].index + 1 || !existsSync(next.value) ||
        !statSync(next.value).isDirectory()) {
        break;
      }
      fullDirs.push(resolve(next.value));
      taken.add(j);
    }
  }
  const positional = tokens.filter((token, i) => token.kind === "positional" && !taken.has(i)).map((token) => token.value);
  const [action = "build", ...operands] = positional;
  // docker takes a subcommand before its arguments.
  const subcommand = action === "docker" ? operands.shift() ?? "" : "";
  const [platform = ""] = operands;
  // publish runs dist, apt, sums and docker build, and takes their options.
  const imageBuild = action === "publish" || subcommand === "build";
  const aptBuild = ["apt", "publish"].includes(action);
  const distBuild = ["dist", "publish"].includes(action);
  const imagePush = subcommand === "push";
  if (registry === null && (imageBuild || imagePush) && process.env.SIMPLE_CA_REGISTRY) {
    registry = process.env.SIMPLE_CA_REGISTRY;
  }
  if (keyFile === null && aptBuild && process.env.SIMPLE_CA_GPG_KEY_FILE) {
    keyFile = process.env.SIMPLE_CA_GPG_KEY_FILE;
  }
  if (passphraseFile === null && aptBuild && process.env.SIMPLE_CA_GPG_PASSPHRASE_FILE) {
    passphraseFile = process.env.SIMPLE_CA_GPG_PASSPHRASE_FILE;
  }

  // Each refusal names its reason before the usage.
  const refusal = [
    [!["build", "trust", "test", "check", "clean", "assets", "docker", "deb", "dist", "install", "apt",
      "sums", "setup", "publish"].includes(action), `unknown action "${action}"`],
    [action === "docker" && !["build", "push"].includes(subcommand), "docker takes the subcommand build or push"],
    [action === "sums" && positional.length > 3, "sums takes an optional DIR and GLOB alone"],
    [action === "apt" && positional.length > 3, "apt takes an optional SOURCE and DEST alone"],
    [action === "publish" && positional.length > 2, "publish takes an optional list of platforms alone"],
    [aptBuild && keyFile === null, `${action} needs the signing key: give --key FILE or export SIMPLE_CA_GPG_KEY_FILE`],
    [!aptBuild && keyFile !== null, "--key goes with apt and publish alone"],
    [keyFile === "", "--key needs a file"],
    [!aptBuild && passphraseFile !== null, "--passphrase-file goes with apt and publish alone"],
    [passphraseFile === "", "--passphrase-file needs a file"],
    [action !== "publish" && glob !== null, "--glob goes with publish alone"],
    [glob === "", "--glob needs a glob"],
    [fullDirs !== null && !imageBuild && !imagePush, "--full goes with docker and publish alone"],
    [imagePush && fullDirs !== null && fullDirs.length > 0, "--full of docker push takes no directory"],
    [imagePush && registry === null, "docker push needs the registry: give --registry or export SIMPLE_CA_REGISTRY"],
    [selfContained && action !== "trust", "--self-contained goes with trust alone"],
    [push && action !== "publish", "--push goes with publish alone"],
    [prune && !imageBuild, "--prune goes with docker build and publish alone"],
    [dpkg && !distBuild, "--dpkg goes with dist and publish alone"],
    [allPlatforms && !distBuild, "--all goes with dist and publish alone"],
    [registry !== null && !imageBuild && !imagePush, "--registry goes with docker and publish alone"],
    [registry === "", "--registry needs a registry"],
    [context !== null && !["docker", "publish", "deb", "dist", "apt", "setup"].includes(action),
      "--context goes with docker, publish, deb, dist, apt and setup alone"],
    [context === "", "--context needs a Docker context"],
    [["deb", "dist", "install", "setup"].includes(action) && platform !== "", `${action} takes no argument`],
    [imagePush && platform !== "", "docker push takes no argument"],
  ].find(([refused]) => refused);
  if (refusal) {
    console.error(`build.mjs: ${refusal[1]}\n\n${usage}`);
    process.exit(2);
  }

  // --context forces the Docker context of every docker and buildx command.
  if (context !== null) {
    process.env.DOCKER_CONTEXT = context;
  }

  // The image builds take a comma-separated list of platforms.
  const platforms = platform === "" ? [] : platform.split(",");
  if (imageBuild && platforms.some((p) => !/^[a-z0-9]+\/[a-z0-9]+(\/[a-z0-9]+)?$/.test(p))) {
    console.error("platforms must be given as <os>/<arch>[,<os>/<arch>...], e.g. linux/amd64,linux/arm64");
    process.exit(2);
  }

  if (platform !== "" && !imageBuild && !["apt", "sums"].includes(action)) {
    const [goos, goarch, ...rest] = platform.split("/");
    if (!goos || !goarch || rest.length > 0) {
      console.error("platform must be given as <goos>/<goarch>, e.g. linux/amd64");
      process.exit(2);
    }
    env.GOOS = goos;
    env.GOARCH = goarch;
  }

  // publish builds the Debian packages that its apt step signs.
  Object.assign(options, { action, subcommand, platform, positional, selfContained, push, prune, dpkg: dpkg || action === "publish",
    allPlatforms, registry, keyFile, passphraseFile, glob, fullDirs });
}
