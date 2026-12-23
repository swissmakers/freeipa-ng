"""Exercise the Gitea registry policy without network access."""
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "ng_registry", Path(__file__).resolve().parents[1] / "registry.py")
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)
SHA = "b" * 40


class RegistryTests(unittest.TestCase):
    def test_development_tags(self):
        version = "5.0.0.dev202612230001+gitbbbbbbb"
        self.assertEqual(registry.tags(SHA, version), [
            SHA, "v5.0.0.dev202612230001-gitbbbbbbb", "main"])
        self.assertIn("latest", registry.tags(SHA, version, True))

    def test_release_tags(self):
        self.assertNotIn("latest", registry.tags(SHA, "5.0.0b1"))
        self.assertNotIn("latest", registry.tags(SHA, "5.0.0rc1"))
        self.assertIn("latest", registry.tags(SHA, "5.0.0"))

    def test_invalid_version_or_revision(self):
        for value in ("", "5.0.0/abc", "5.0.0.dev202612230001+gitdeadbee"):
            with self.assertRaises(ValueError):
                registry.tags(SHA, value)

    def test_registry_configuration(self):
        self.assertEqual(registry.destinations({}), [])
        targets = registry.destinations(dict(
            HARBOR_REGISTRY="registry.example.test:8443", HARBOR_PROJECT="images",
            HARBOR_USERNAME="robot$ci", HARBOR_PASSWORD="test",
            DOCKERHUB_USERNAME="Test", DOCKERHUB_TOKEN="test",
            GHCR_USERNAME="test", GHCR_NAMESPACE="team", GHCR_TOKEN="test"))
        self.assertEqual([t[:2] for t in targets], [
            ("registry.example.test:8443", "images"), ("docker.io", "test"),
            ("ghcr.io", "team")])

    def test_incomplete_or_invalid_settings(self):
        for env in (dict(HARBOR_PROJECT="images"), dict(GHCR_TOKEN="test"),
                    dict(DOCKERHUB_USERNAME="example/test", DOCKERHUB_TOKEN="test")):
            with self.assertRaises(ValueError):
                registry.destinations(env)

    def test_empty_configuration_never_logs_in(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(registry, "run") as run:
            registry.publish(SHA, "local")
            run.assert_not_called()

    def test_invalid_platforms(self):
        for platforms in ([], ["linux/ppc64le"], ["linux/amd64"] * 2):
            with self.assertRaises(ValueError):
                registry.build(SHA, platforms, "local")

    def test_publish_rejects_a_stale_head(self):
        env = {"GHCR_USERNAME": "tester", "GHCR_TOKEN": "test"}
        metadata = registry.json.dumps([{"Config": {"Labels": {
            "org.opencontainers.image.revision": SHA,
            "org.opencontainers.image.version": "5.0.0rc1"}}}])
        with patch.dict(os.environ, env, clear=True), \
                patch.object(registry, "output", side_effect=[metadata, "other refs/heads/main"]), \
                patch.object(registry, "run") as run:
            with self.assertRaises(ValueError):
                registry.publish(SHA, "local")
            run.assert_not_called()

    def test_publish_uses_temporary_auth_and_all_images(self):
        env = {"GHCR_USERNAME": "tester", "GHCR_TOKEN": "example", "GHCR_NAMESPACE": "team"}
        metadata = registry.json.dumps([{"Config": {"Labels": {
            "org.opencontainers.image.revision": SHA,
            "org.opencontainers.image.version": "5.0.0rc1"}}}])

        def fake(*args, **kwargs):
            if args[1] == "login":
                self.assertEqual(kwargs["input"], "example\n")
                self.assertNotIn("example", args)
            else:
                self.assertIn("--all", args)
                self.assertIn("v2s2", args)
                Path(args[args.index("--digestfile") + 1]).write_text("digest")

        with patch.dict(os.environ, env, clear=True), \
                patch.object(registry, "output", side_effect=[metadata, SHA + " refs/heads/main"]), \
                patch.object(registry, "run", side_effect=fake) as run:
            registry.publish(SHA, "local")
            self.assertEqual([c.args[-1] for c in run.call_args_list[1:]],
                             ["docker://ghcr.io/team/freeipa-ng:" + t
                              for t in (SHA, "v5.0.0rc1", "main")])
            self.assertFalse(Path(run.call_args_list[0].args[3]).parent.exists())
