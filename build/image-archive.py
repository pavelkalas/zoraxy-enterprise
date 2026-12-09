#!/usr/bin/env python3
"""Package a prepared Alpine root filesystem as a Docker-load image."""

import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
from datetime import datetime, timezone


ENV = [
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "TZ=Etc/UTC", "ZEROTIER=false", "AUTORENEW=86400", "CFGUPGRADE=true",
    "DB=auto", "DOCKER=true", "EARLYRENEW=30", "ENABLELOG=true",
    "FASTGEOIP=false", "MDNS=true", "MDNSNAME=''", "NOAUTH=false",
    "PLUGIN=/opt/zoraxy/plugin/", "PORT=8000", "SSHLB=false",
    "UPDATE_GEOIP=false", "VERSION=false", "WEBROOT=./www",
]


def add_bytes(archive, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    archive.addfile(info, io.BytesIO(data))


def build_image(root, output):
    for path in ("usr/local/bin/zoraxy", "usr/local/bin/zoraxy-entrypoint",
                 "usr/bin/sudo", "usr/bin/nc", "usr/sbin/sshd",
                 "usr/sbin/update-ca-certificates", "lib/ld-musl-x86_64.so.1"):
        if not os.path.isfile(os.path.join(root, path)):
            raise ValueError("missing required image file: " + path)
    for path in ("etc/resolv.conf", "dev/null", "dev/urandom", "sbin/apk"):
        if os.path.lexists(os.path.join(root, path)):
            raise ValueError("temporary build file remains in image: " + path)

    def preserve_permissions(info):
        # WSL 1 cannot retain sudo's setuid bit on its filesystem.
        if info.name == "./usr/bin/sudo":
            info.mode = 0o4755
        return info

    output_dir = os.path.dirname(os.path.abspath(output))
    with tempfile.TemporaryDirectory(prefix=".zoraxy-image-", dir=output_dir) as work:
        layer_path = os.path.join(work, "layer.tar")
        with tarfile.open(layer_path, "w", format=tarfile.PAX_FORMAT) as layer:
            layer.add(root, arcname=".", recursive=True, filter=preserve_permissions)
        digest = hashlib.sha256()
        with open(layer_path, "rb") as layer:
            for block in iter(lambda: layer.read(1024 * 1024), b""):
                digest.update(block)
        layer_hash = digest.hexdigest()
        created = datetime.now(timezone.utc).isoformat()
        config = {
            "created": created,
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ENV,
                "Cmd": ["/bin/sh"],
                "Entrypoint": ["/usr/local/bin/zoraxy-entrypoint"],
                "WorkingDir": "/opt/zoraxy/config",
                "Volumes": {"/opt/zoraxy/config/": {}},
                "Labels": {"com.imuslab.zoraxy.container-identifier": "Zoraxy"},
                "Healthcheck": {
                    "Test": ["CMD-SHELL", "nc -vz 127.0.0.1 $PORT || exit 1"],
                    "StartPeriod": 5000000000, "Interval": 15000000000,
                    "Timeout": 5000000000, "Retries": 3,
                },
            },
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + layer_hash]},
            "history": [{"created": created, "created_by": "Zoraxy offline image build"}],
        }
        config_data = json.dumps(config, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        config_name = hashlib.sha256(config_data).hexdigest() + ".json"
        layer_name = layer_hash + "/layer.tar"
        manifest_data = json.dumps([{
            "Config": config_name,
            "RepoTags": ["zoraxy-multi:latest"],
            "Layers": [layer_name],
        }], separators=(",", ":")).encode("utf-8")
        temporary_output = os.path.join(work, "image.tar")
        with tarfile.open(temporary_output, "w", format=tarfile.PAX_FORMAT) as result:
            result.add(layer_path, arcname=layer_name, recursive=False)
            add_bytes(result, config_name, config_data)
            add_bytes(result, "manifest.json", manifest_data)
        os.replace(temporary_output, output)


def main():
    if len(sys.argv) != 3:
        print("Usage: image-archive.py ROOTFS OUTPUT.tar", file=sys.stderr)
        return 2
    try:
        build_image(*sys.argv[1:])
    except (OSError, ValueError, tarfile.TarError) as error:
        print("CHYBA pri vytvareni image: {}".format(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
