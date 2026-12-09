import hashlib
import importlib.util
import io
import json
import os
import tarfile
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("image_archive", os.path.join(os.path.dirname(__file__), "image-archive.py"))
image_archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(image_archive)


class ImageArchiveTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = os.path.join(self.directory.name, "rootfs")
        self.output = os.path.join(self.directory.name, "image.tar")
        for path in ("usr/local/bin/zoraxy", "usr/local/bin/zoraxy-entrypoint",
                     "usr/bin/sudo", "usr/bin/nc", "usr/sbin/sshd",
                     "usr/sbin/update-ca-certificates", "lib/ld-musl-x86_64.so.1"):
            filename = os.path.join(self.root, path)
            os.makedirs(os.path.dirname(filename), exist_ok=True)
            with open(filename, "wb") as file:
                file.write(path.encode())

    def test_image_metadata_and_sudo_permissions(self):
        image_archive.build_image(self.root, self.output)
        with tarfile.open(self.output) as archive:
            manifest = json.load(archive.extractfile("manifest.json"))[0]
            config_data = archive.extractfile(manifest["Config"]).read()
            config = json.loads(config_data)
            self.assertEqual(manifest["RepoTags"], ["zoraxy-multi:latest"])
            self.assertEqual(manifest["Config"], hashlib.sha256(config_data).hexdigest() + ".json")
            self.assertEqual(config["config"]["Env"], image_archive.ENV)
            self.assertEqual(config["config"]["Entrypoint"], ["/usr/local/bin/zoraxy-entrypoint"])
            self.assertEqual(config["config"]["Healthcheck"]["Retries"], 3)
            layer_data = archive.extractfile(manifest["Layers"][0]).read()
            self.assertEqual(config["rootfs"]["diff_ids"], ["sha256:" + hashlib.sha256(layer_data).hexdigest()])
            with tarfile.open(fileobj=io.BytesIO(layer_data)) as layer:
                self.assertEqual(layer.getmember("./usr/bin/sudo").mode, 0o4755)
                self.assertEqual(layer.extractfile("./usr/local/bin/zoraxy").read(), b"usr/local/bin/zoraxy")

    def test_invalid_root_preserves_previous_output(self):
        with open(self.output, "wb") as file:
            file.write(b"previous image")
        os.makedirs(os.path.join(self.root, "etc"))
        with open(os.path.join(self.root, "etc/resolv.conf"), "w") as file:
            file.write("temporary DNS")
        with self.assertRaises(ValueError):
            image_archive.build_image(self.root, self.output)
        with open(self.output, "rb") as file:
            self.assertEqual(file.read(), b"previous image")


if __name__ == "__main__":
    unittest.main()
