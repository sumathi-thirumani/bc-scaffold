"""Read locked uv package versions without inventing dependency relationships."""
import tomllib

from packaging.utils import canonicalize_name


class UvRelationshipVersionResolver:
    def __init__(self, lock_text):
        self.versions = {}
        for package in tomllib.loads(lock_text).get('package', []):
            name, version = package.get('name'), package.get('version')
            if name and version:
                self.versions.setdefault(canonicalize_name(name), set()).add(version)

    def resolve(self, name):
        versions = sorted(self.versions.get(canonicalize_name(name), set()))
        return {'package': name, 'occurrences': [
            {'package': name, 'version': version, 'is_root': False,
             'introducers': [], 'paths': []}
            for version in versions
        ]}
