#!/usr/bin/env python3
"""Build and publish the server image from the checked-out main revision."""
import argparse
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def tags(revision, version, latest=False):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a full Git SHA")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:a\d+|b\d+|rc\d+)?"
                        r"(?:\.dev\d{12}\+git[0-9a-f]{7,40})?", version):
        raise ValueError("Unexpected IPA version label")
    if "+" in version and not revision.startswith(version.split("+git")[1]):
        raise ValueError("The version does not match the checkout")
    result = [revision, "v" + version.replace("+", "-"), "main"]
    if latest or re.fullmatch(r"\d+\.\d+\.\d+", version):
        result.append("latest")
    return result


def destinations(env):
    targets = []
    for provider, fields, default in (
        ("HARBOR", ("REGISTRY", "PROJECT", "USERNAME", "PASSWORD"), None),
        ("DOCKERHUB", ("USERNAME", "TOKEN"), "docker.io"),
        ("GHCR", ("USERNAME", "TOKEN"), "ghcr.io"),
    ):
        values = [env.get(f"{provider}_{field}", "") for field in fields]
        if not any(values):
            continue
        if not all(values):
            raise ValueError(f"Incomplete {provider} settings")
        user, password = values[-2:]
        if default:
            registry = default
            namespace = env.get(f"{provider}_NAMESPACE") or user.lower()
        else:
            registry, namespace = values[:2]
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?", registry):
            raise ValueError(f"Invalid {provider} registry hostname")
        if not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", namespace):
            raise ValueError(f"Invalid {provider} namespace")
        targets.append((registry, namespace, user, password))
    return targets


def build(revision, platforms, manifest):
    if platforms not in (["linux/amd64"], ["linux/amd64", "linux/arm64"]):
        raise ValueError("Expected linux/amd64 or linux/amd64,linux/arm64")
    if len(platforms) > 1:
        base = next(line.split("=", 1)[1] for line in
                    Path("container/Containerfile").read_text().splitlines()
                    if line.startswith("ARG BASE="))
        run("podman", "run", "--rm", "--platform", "linux/arm64", "--network",
            "none", "--entrypoint", "/bin/true", base)
    stamp = datetime.datetime.fromtimestamp(
        int(output("git", "show", "-s", "--format=%ct", "HEAD")),
        datetime.timezone.utc).strftime("%Y%m%d%H%M")
    images = []
    versions = set()
    for platform in platforms:
        arch = platform.split("/")[1]
        image = f"{manifest}-{arch}"
        run("container/build-ng.sh", "--platform", platform, "--only-tag",
            "--keep-cache", "--tag", image,
            env=dict(os.environ, NG_SNAPSHOT_STAMP=stamp))
        data = json.loads(output("podman", "image", "inspect", image))[0]
        labels = data["Config"]["Labels"]
        if (data["Architecture"] != arch or data["Os"] != "linux" or
                labels["org.opencontainers.image.revision"] != revision):
            raise ValueError(f"Incorrect image metadata for {platform}")
        versions.add(labels["org.opencontainers.image.version"])
        run("container/tests/ng/image-checks.sh", image)
        if arch == "amd64":
            run("contrib/ng/acceptance/privacy.sh", image)
        images.append(image)
    if len(versions) != 1:
        raise ValueError("Platform versions differ")
    version = versions.pop()
    tags(revision, version)
    if subprocess.run(["podman", "manifest", "exists", manifest]).returncode == 0:
        run("podman", "manifest", "rm", manifest)
    run("podman", "manifest", "create", manifest)
    for image in images:
        run("podman", "manifest", "add", manifest, "containers-storage:" + image)
    info = json.loads(output("podman", "manifest", "inspect", manifest))
    actual = [row["platform"]["os"] + "/" + row["platform"]["architecture"]
              for row in info["manifests"]]
    if sorted(actual) != platforms:
        raise ValueError("Unexpected image platforms")
    print("Tested", manifest, version, ", ".join(platforms))


def publish(revision, manifest):
    env = os.environ
    targets = destinations(env)
    for key in ("HARBOR_PASSWORD", "DOCKERHUB_TOKEN", "GHCR_TOKEN"):
        os.environ.pop(key, None)
    if not targets:
        print("No registries configured. Local build only.")
        return
    metadata = json.loads(output("podman", "image", "inspect", manifest + "-amd64"))[0]
    labels = metadata["Config"]["Labels"]
    if labels["org.opencontainers.image.revision"] != revision:
        raise ValueError("Incorrect source revision")
    names = tags(revision, labels["org.opencontainers.image.version"],
                 env.get("NG_PUBLISH_LATEST") == "true")
    if output("git", "ls-remote", "--exit-code", "origin", "refs/heads/main").split()[0] != revision:
        raise ValueError("main has moved. Skipping publication of an older build")
    with tempfile.TemporaryDirectory() as tmp:
        auth = str(Path(tmp) / "auth.json")
        digest = Path(tmp) / "digest"
        for registry, namespace, user, password in targets:
            run("podman", "login", "--authfile", auth, "--username", user,
                "--password-stdin", registry, input=password + "\n", text=True)
            repo = f"{registry}/{namespace}/freeipa-ng"
            for name in names:
                run("podman", "manifest", "push", "--all", "--format", "v2s2",
                    "--authfile", auth, "--digestfile", str(digest), manifest,
                    f"docker://{repo}:{name}")
                print(f"{repo}:{name}", digest.read_text().strip(), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "publish"))
    args = parser.parse_args()
    revision = output("git", "rev-parse", "HEAD")
    if os.environ["GITHUB_REF"] != "refs/heads/main" or revision != os.environ["GITHUB_SHA"]:
        raise ValueError("Only the triggering main revision can be used")
    run_id = os.environ["GITHUB_RUN_ID"]
    if not run_id.isdecimal():
        raise ValueError("Invalid workflow run ID")
    manifest = f"localhost/freeipa-ng:{revision}-{run_id}"
    if args.action == "build":
        if output("git", "status", "--porcelain"):
            raise ValueError("Build from a clean checkout")
        platforms = os.getenv("NG_PLATFORMS") or "linux/amd64,linux/arm64"
        build(revision, platforms.split(","), manifest)
    else:
        publish(revision, manifest)


if __name__ == "__main__":
    main()
