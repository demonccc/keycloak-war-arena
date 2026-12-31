"""Verify packaged Maven binaries against independently downloaded release bytes."""
import hashlib
import re
import subprocess
import tarfile
from functools import lru_cache
from pathlib import PurePosixPath
from tempfile import TemporaryFile

import requests


def packaged_jar_hashes(image):
    container = subprocess.check_output(["docker", "create", image], text=True).strip()
    try:
        with TemporaryFile() as stream:
            subprocess.run(["docker", "cp", container + ":/opt/keycloak/lib/lib/main/.", "-"],
                           stdout=stream, check=True)
            stream.seek(0)
            jars = {}
            with tarfile.open(fileobj=stream, mode="r|*") as archive:
                for member in archive:
                    path = PurePosixPath(member.name)
                    if len(path.parts) == 1 and path.suffix == ".jar" and member.isfile():
                        if path.name in jars:
                            raise ValueError(f"Duplicate archive entry: {path.name}")
                        with archive.extractfile(member) as binary:
                            jars[path.name] = hashlib.file_digest(binary, "sha256").hexdigest()
            return jars
    finally:
        subprocess.run(["docker", "rm", "-v", container], check=True)


@lru_cache(maxsize=None)
def release_digest(group, artifact, version):
    url = (f"https://repo.maven.apache.org/maven2/{group.replace('.', '/')}/{artifact}/"
           f"{version}/{artifact}-{version}.jar")
    with requests.get(url, stream=True, timeout=(10, 60)) as response:
        if response.status_code == 404:
            return None
        response.raise_for_status()
        digest = hashlib.sha256()
        for block in response.iter_content(1024 * 1024):
            digest.update(block)
        return digest.hexdigest()


def release_evidence(jars, coordinates):
    evidence = []
    for coordinate in coordinates:
        group, artifact = coordinate.split(":")
        prefix = f"{group}.{artifact}-"
        for name, actual in jars.items():
            if not name.startswith(prefix):
                continue
            version = name[len(prefix):-4]
            if not re.fullmatch(r"[0-9][A-Za-z0-9._+-]*", version):
                continue
            reference = release_digest(group, artifact, version)
            evidence.append({"jar": name, "coordinate": coordinate, "version": version,
                             "sha256": actual, "upstream_sha256": reference})
    return evidence


@lru_cache(maxsize=None)
def osv_ids(coordinate, version):
    query = {"package": {"name": coordinate, "ecosystem": "Maven"}, "version": version}
    found = set()
    while True:
        result = requests.post("https://api.osv.dev/v1/query", json=query, timeout=(10, 45))
        result.raise_for_status()
        page = result.json()
        for entry in page.get("vulns", []):
            if not entry.get("withdrawn"):
                found.add(entry["id"])
                found.update(entry.get("aliases", []))
        token = page.get("next_page_token")
        if not token:
            return found
        query["page_token"] = token
