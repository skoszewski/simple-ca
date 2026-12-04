import { cpSync, existsSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { changelogVersion, options, root, run, scratchDir, src, step, works } from "./context.mjs";
import { writeSums } from "./sums.mjs";

/**
 * Runs the subcommand of docker: build, or push, which takes the images build names without
 * --registry, below SIMPLE_CA_REGISTRY when it is set.
 */
export async function docker() {
  if (options.subcommand === "build") {
    buildImages();
  } else {
    pushImages(process.env.SIMPLE_CA_REGISTRY);
  }
}

// The prefix of the image names below registry, empty without one.
const prefixOf = (registry) => registry ? `${registry.replace(/\/+$/, "")}/` : "";

// The tags of the image name of version below prefix.
const tagsOf = (prefix, name, version) => [`${prefix}${name}:${version}`, `${prefix}${name}:latest`];

/** Returns the version of the images, that of CHANGELOG.md. */
function imageVersion() {
  if (!changelogVersion) {
    console.error("CHANGELOG.md has no \"## x.y.z\" entry");
    process.exit(1);
  }
  return changelogVersion;
}

/**
 * Pushes the local images of the version, those below the registry source, to the registry of
 * --registry, with simple-ca-full when --full is given.
 */
export function pushImages(source) {
  const version = imageVersion();
  const local = prefixOf(source);
  const target = prefixOf(options.registry);
  const names = ["simple-ca", ...(options.fullDirs === null ? [] : ["simple-ca-full"])];

  // Every image is checked before the first push.
  const missing = names.map((name) => `${local}${name}:${version}`)
    .filter((tag) => !works("docker", ["image", "inspect", tag]));
  if (missing.length > 0) {
    console.error(`build.mjs: no local image ${missing.join(", ")}; see ./build.mjs docker build`);
    process.exit(1);
  }
  for (const name of names) {
    for (const tag of tagsOf(target, name, version)) {
      if (tag !== `${local}${name}:${version}`) {
        run("docker", ["image", "tag", `${local}${name}:${version}`, tag]);
      }
      step(`Pushing the image ${tag}...`);
      run("docker", ["image", "push", tag]);
    }
  }
}

/** Builds the images with docker buildx, as the options of the command line say. */
export function buildImages() {
  const { platform, registry, fullDirs } = options;
  const version = imageVersion();
  const prefix = prefixOf(registry);

  // With --full, the release archives and the apt repository are checked before any build.
  const [downloadsDir = join(root, "dist"), repoDir = join(root, "apt")] = fullDirs ?? [];
  const archives = fullDirs !== null && existsSync(downloadsDir) ?
    readdirSync(downloadsDir).filter((name) => name.startsWith(`simple-ca-${version}-`) ||
      name.startsWith(`simple-ca-lite-${version}-`)).filter((name) => /\.(tar\.gz|zip)$/.test(name)) : [];
  if (fullDirs !== null && archives.length === 0) {
    console.error(`--full: ${downloadsDir} holds no release archives of ${version}; see ./build.mjs dist`);
    process.exit(1);
  }
  const missing = fullDirs === null ? [] :
    ["Release", "InRelease", "key.asc"].filter((name) => !existsSync(join(repoDir, name)));
  if (missing.length > 0) {
    console.error(`--full: ${repoDir} has no ${missing.join(", ")}; see ./build.mjs apt`);
    process.exit(1);
  }

  // Builds the image of dockerfile in context with tags into the local image store.
  const buildImage = (dockerfile, context, tags, buildArgs) => {
    const args = [...buildArgs.flatMap((arg) => ["--build-arg", arg]), ...tags.flatMap((tag) => ["-t", tag])];
    step(`Building the image ${tags[0]} with docker...`);
    run("docker", ["buildx", "build", "--load",
      ...(platform === "" ? [] : ["--platform", platform]), "-f", dockerfile, ...args, context]);
  };

  const tags = tagsOf(prefix, "simple-ca", version);
  buildImage(join(src, "Dockerfile"), src, tags, [`VERSION=v${version}`]);

  // simple-ca-full: the image above with the archives, their sum files and the repository.
  if (fullDirs !== null) {
    const stage = scratchDir("image-full");
    try {
      for (const name of archives) {
        cpSync(join(downloadsDir, name), join(stage, "downloads", name));
      }
      writeSums(join(stage, "downloads"), "*");
      cpSync(repoDir, join(stage, "apt"), { recursive: true });
      cpSync(join(root, "Dockerfile.full"), join(stage, "Dockerfile.full"));
      buildImage(join(stage, "Dockerfile.full"), stage, tagsOf(prefix, "simple-ca-full", version), [`BASE=${tags[0]}`]);
    } finally {
      rmSync(stage, { recursive: true, force: true });
    }
  }

  // With --prune, the older versions of both images are removed from the local image store.
  if (options.prune) {
    // The tags of the local images as [repository, tag, id].
    const images = run("docker", ["image", "ls", "--format", "{{.Repository}} {{.Tag}} {{.ID}}"], { capture: true })
      .split("\n").filter(Boolean).map((line) => line.split(" "));
    for (const repo of [`${prefix}simple-ca`, `${prefix}simple-ca-full`]) {
      const own = images.filter(([repository]) => repository === repo);
      const latest = own.find(([, tag]) => tag === "latest");
      if (!latest) {
        step(`Pruning ${repo}: no ${repo}:latest, nothing removed`);
        continue;
      }
      const old = own.filter(([, tag, id]) => id !== latest[2] && tag !== "<none>").map(([, tag]) => `${repo}:${tag}`);
      step(`Pruning ${repo}: ${old.length === 0 ? "no older versions" : `removing ${old.join(", ")}`}`);
      if (old.length > 0) {
        run("docker", ["image", "rm", ...old]);
      }
    }
  }
}

